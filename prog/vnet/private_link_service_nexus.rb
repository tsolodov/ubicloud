# frozen_string_literal: true

# Creates a service with its ports and provider rows and starts the provider
# nexus on it; holds no labels of its own.
class Prog::Vnet::PrivateLinkServiceNexus < Prog::Base
  subject_is :private_link_service

  DEFAULT_POSTGRES_PORTS = [[5432, 5432], [6432, 6432]].freeze

  def self.assemble(project_id:, private_subnet_id:, name:, allowed_principals:, postgres_resource_id:, ports:, ip_address_type:, aws_supported_regions: [], aws_allowed_vpc_endpoints: [], gcp_private_dns_name: nil)
    DB.transaction do
      unless (ps = PrivateSubnet[private_subnet_id])
        fail "No existing private subnet"
      end
      provider = ps.location.provider
      fail "Private link services are only supported on AWS and GCP" unless %w[aws gcp].include?(provider)
      fail "Private link service must have at least one port" if ports.empty?
      if provider == "gcp"
        validate_gcp(ps, PostgresResource[postgres_resource_id], ports)
        ip_address_type = "dual"
      elsif gcp_private_dns_name
        fail "A private DNS name can only be set on a GCP service"
      end
      unless (aws_supported_regions - PrivateLinkServiceAwsResource::SUPPORTED_REGIONS).empty?
        fail "Unsupported AWS region for cross-region access"
      end
      Validation.validate_name(name)

      # AWS: derived from the resource and verified with a TXT record we
      # publish. GCP: optional, the owner's choice, verified by GCP alone.
      private_dns_name = if provider == "gcp"
        PrivateLinkServiceGcpResource.normalize_private_dns_name(gcp_private_dns_name)
      elsif postgres_resource_id
        PrivateLinkService.default_private_dns_name(PostgresResource[postgres_resource_id])
      end

      pls = PrivateLinkService.create(
        project_id:,
        location_id: ps.location_id,
        private_subnet_id: ps.id,
        postgres_resource_id:,
        name:,
        allowed_principals: Sequel.pg_array(allowed_principals, :text),
        private_dns_name:,
        ip_address_type:,
      )
      # One INSERT for all ports.
      port_ids = PrivateLinkServicePort.import(
        [:private_link_service_id, :port, :target_port],
        ports.map { |port, target_port| [pls.id, port, target_port] },
        return: :primary_key,
      )

      if provider == "gcp"
        PrivateLinkServiceGcpResource.create_with_id(pls, gcp_vpc_id: ps.gcp_vpc.id, **PrivateLinkServiceGcpResource.initial_names(pls.ubid))
      else
        aws = PrivateLinkServiceAwsResource.create_with_id(pls, supported_regions: Sequel.pg_array((aws_supported_regions - [ps.location.name]).uniq.sort, :text))
        unless aws_allowed_vpc_endpoints.empty?
          PrivateLinkServiceAwsAllowedEndpoint.multi_insert(aws_allowed_vpc_endpoints.map { |vpc_endpoint_id, description| {private_link_service_aws_resource_id: aws.id, vpc_endpoint_id:, description:} })
        end
        PrivateLinkServicePortAwsResource.import([:id], port_ids.zip)
      end

      Strand.create_with_id(pls, prog: "Vnet::#{provider.capitalize}::PrivateLinkServiceNexus", label: "start")
    end
  end

  def self.validate_gcp(ps, pg, ports)
    fail Validation::ValidationFailed.new("postgres_resource_id" => "A GCP service needs a PostgreSQL resource") unless pg
    unless pg.use_separate_management_nic? && pg.servers.all? { it.vm.management_nic }
      fail Validation::ValidationFailed.new("postgres_resource_id" => "The PostgreSQL resource must use dual-NIC servers")
    end
    unless ports.all? { |port, target_port| port == target_port }
      fail Validation::ValidationFailed.new("ports" => "GCP does not remap ports: port and target port must be equal")
    end
    allowed = PrivateLinkServiceGcpResource.allowed_ports(pg.project)
    unless (refused = ports.map(&:last) - allowed).empty?
      fail Validation::ValidationFailed.new("ports" => "Port #{refused.join(", ")} cannot be exposed; this project may expose: #{allowed.empty? ? "none" : allowed.join(", ")}")
    end
    fail Validation::ValidationFailed.new("private_subnet_id" => "The private subnet has no GCP VPC yet") unless ps.gcp_vpc
  end
end
