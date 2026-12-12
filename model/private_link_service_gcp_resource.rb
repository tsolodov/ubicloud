# frozen_string_literal: true

require_relative "../model"

class PrivateLinkServiceGcpResource < Sequel::Model
  many_to_one :private_link_service, key: :id, read_only: true
  many_to_one :gcp_vpc, read_only: true
  one_to_many :nat_subnets, class: :PrivateLinkServiceGcpNatSubnet, order: :cidr, read_only: true
  one_to_many :connections, class: :PrivateLinkServiceGcpConnection, order: :psc_connection_id, read_only: true

  plugin :association_dependencies, nat_subnets: :destroy, connections: :destroy
  plugin ResourceMethods, referencing: UBID::TYPE_PRIVATE_LINK_SERVICE

  CONSUMER_TYPES = %w[endpoint project network].freeze
  COMPUTE_URL_PREFIX = "https://www.googleapis.com/compute/v1/"
  DEFAULT_CONNECTION_LIMIT = 10
  ACCEPT_KEYS = {"endpoint" => :endpoint_url, "project" => :project_id_or_num, "network" => :network_url}.freeze

  def self.consumer_types
    CONSUMER_TYPES
  end

  def self.normalize(value)
    value.to_s.strip.delete_prefix(COMPUTE_URL_PREFIX)
  end

  def name_prefix
    "pl-#{ubid[-20..]}"
  end

  def credential
    private_link_service.location.location_credential_gcp
  end

  def gcp_project_id
    credential.project_id
  end

  def gcp_region
    private_link_service.location.name.delete_prefix("gcp-")
  end

  def service_attachment_name
    "#{name_prefix}-sa"
  end

  def accept_entries
    consumer_accept_list.to_a.map { [it["value"], it["connection_limit"]] }
  end

  def accept_values
    accept_entries.map(&:first)
  end

  def fetch_service_attachment
    credential.service_attachments_client.get(project: gcp_project_id, region: gcp_region, service_attachment: service_attachment_name)
  rescue Google::Cloud::NotFoundError
    nil
  end

  # Returns the attachment's connected endpoints after mirroring them.
  def refresh_connections(attachment = fetch_service_attachment)
    endpoints = attachment ? attachment.connected_endpoints.to_a : []
    DB.transaction do
      seen = endpoints.map do |ep|
        psc_connection_id = ep.psc_connection_id.to_s
        values = {
          endpoint_url: self.class.normalize(ep.endpoint_with_id.empty? ? ep.endpoint : ep.endpoint_with_id),
          endpoint_name_url: self.class.normalize(ep.endpoint),
          consumer_network: self.class.normalize(ep.consumer_network),
          status: ep.status.to_s,
          refreshed_at: Time.now,
        }
        PrivateLinkServiceGcpConnection.dataset
          .insert_conflict(target: [:private_link_service_gcp_resource_id, :psc_connection_id], update: values)
          .insert(values.merge(private_link_service_gcp_resource_id: id, psc_connection_id:))
        psc_connection_id
      end
      connections_dataset.exclude(psc_connection_id: seen).delete(force: true)
      associations.delete(:connections)
    end
    endpoints
  end

  def decide_connection(psc_connection_id, action)
    psc_connection_id = psc_connection_id.to_s.strip
    unless psc_connection_id.match?(/\A\d{1,20}\z/)
      fail Validation::ValidationFailed.new("psc_connection_id" => "PSC connection ID must be a number")
    end
    unless %w[accept reject revoke].include?(action)
      fail Validation::ValidationFailed.new("psc_connection_id" => "Unknown action")
    end

    refresh_connections
    unless (conn = connections_dataset.first(psc_connection_id:))
      fail Validation::ValidationFailed.new("psc_connection_id" => "No connection with this ID has reached the service yet; the consumer must create the endpoint first")
    end

    value = case consumer_type
    when "endpoint" then conn.endpoint_url
    when "project" then conn.consumer_project
    else conn.consumer_network
    end

    accept = accept_entries.reject { |v, _| v == value }
    reject = consumer_reject_list.to_a - [value]
    case action
    when "accept" then accept << [value, (consumer_type == "endpoint") ? 1 : DEFAULT_CONNECTION_LIMIT]
    when "reject" then reject << value
    end
    update_consumer_lists(consumer_type, accept, reject)
  end

  def update_consumer_lists(type, accept, reject)
    unless CONSUMER_TYPES.include?(type)
      fail Validation::ValidationFailed.new("consumer_type" => "Must be one of: #{CONSUMER_TYPES.join(", ")}")
    end
    accept = accept.map { |v, limit| [self.class.normalize(v), (type == "endpoint") ? 1 : (limit || DEFAULT_CONNECTION_LIMIT).to_i] }.reject { |v, _| v.empty? }.uniq(&:first)
    reject = reject.map { self.class.normalize(it) }.reject(&:empty?).uniq
    pattern = case type
    when "endpoint" then %r{\Aprojects/[^/]+/regions/[^/]+/forwardingRules/[^/]+\z}
    when "network" then %r{\Aprojects/[^/]+/global/networks/[^/]+\z}
    else /\A([a-z][a-z0-9-]{4,28}[a-z0-9]|\d+)\z/
    end
    bad = (accept.map(&:first) + reject).reject { it.match?(pattern) }
    fail Validation::ValidationFailed.new("consumer_accept_list" => "Not a valid #{type}: #{bad.join(", ")}") unless bad.empty?
    fail Validation::ValidationFailed.new("consumer_accept_list" => "At most 5000 accepted and 64 rejected entries") if accept.size > 5000 || reject.size > 64
    fail Validation::ValidationFailed.new("consumer_accept_list" => "Connection limit must be between 1 and 1000") unless accept.all? { |_, limit| limit.between?(1, 1000) }
    fail Validation::ValidationFailed.new("consumer_reject_list" => "A consumer cannot be both accepted and rejected") unless (accept.map(&:first) & reject).empty?

    update(
      consumer_type: type,
      consumer_accept_list: Sequel.pg_jsonb_wrap(accept.map { |value, connection_limit| {"value" => value, "connection_limit" => connection_limit} }),
      consumer_reject_list: Sequel.pg_array(reject, :text),
    )
    private_link_service.incr_update_permissions
  end

  def desired_accept_lists
    key = ACCEPT_KEYS.fetch(consumer_type).to_s.gsub(/_(\w)/) { $1.upcase }
    accept_entries.map do |value, limit|
      value = COMPUTE_URL_PREFIX + value unless consumer_type == "project"
      {key => value, "connectionLimit" => limit}
    end
  end

  def desired_reject_lists
    consumer_reject_list.to_a.map { (consumer_type == "project") ? it : COMPUTE_URL_PREFIX + it }
  end
end
