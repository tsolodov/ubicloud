# frozen_string_literal: true

require "google/cloud/compute/v1"

# PoC. Every ensure_* label is idempotent; the chain re-runs on reconcile.
class Prog::Vnet::Gcp::PrivateLinkServiceNexus < Prog::Base
  include GcpLro
  include GcpFirewallPolicy

  subject_is :private_link_service, :private_link_service_gcp_resource

  V1 = Google::Cloud::Compute::V1

  BACKGROUND_LABELS = %w[wait reconcile_connections].freeze
  DESTROY_LABELS = %w[destroy delete_service_attachment delete_forwarding_rule delete_backend_service delete_negs remove_guest_routes delete_health_check delete_firewall_rules delete_psc_subnets].freeze

  PSC_NAT_POOL = "100.16.0.0/19"
  PSC_NAT_PREFIX = 25
  PSC_NAT_USABLE = 124
  PSC_NAT_HEADROOM = 25
  HEALTH_CHECK_RANGES = ["35.191.0.0/16", "130.211.0.0/22"].freeze
  FIREWALL_PRIORITIES = (9000..9998).step(2)
  REFRESH_SECONDS = 5 * 60
  USER_NIC = "user-nic"
  NETPLAN_PATH = "/etc/netplan/62-ubicloud-psc.yaml"

  def gcp
    private_link_service_gcp_resource
  end

  def credential
    @credential ||= gcp.credential
  end

  def gcp_project_id
    @gcp_project_id ||= gcp.gcp_project_id
  end

  def gcp_region
    @gcp_region ||= gcp.gcp_region
  end

  def firewall_policy_name
    gcp.gcp_vpc.name
  end

  def gce_name(suffix)
    "#{gcp.name_prefix}-#{suffix}"
  end

  def project_path
    "projects/#{gcp_project_id}"
  end

  def region_path
    "#{project_path}/regions/#{gcp_region}"
  end

  def network_url
    "#{project_path}/global/networks/#{gcp.gcp_vpc.name}"
  end

  def subnet_url
    "#{region_path}/subnetworks/ubicloud-#{private_link_service.private_subnet.ubid}"
  end

  def zones
    @zones ||= private_link_service.location.azs.map { "#{gcp_region}-#{it.az}" }.sort
  end

  def neg_url(zone)
    "#{project_path}/zones/#{zone}/networkEndpointGroups/#{gce_name("neg-#{zone}")}"
  end

  def server_vms
    private_link_service.postgres_resource&.servers&.map(&:vm) || []
  end

  def vm_zone(vm)
    "#{gcp_region}-#{vm.vm_gcp_resource.location_az.az}"
  end

  def gone?
    yield
    false
  rescue Google::Cloud::NotFoundError
    true
  end

  # First call starts the operation the block returns and naps; later calls
  # poll it. Returns the error message of a failed operation.
  def run_op(key)
    if frame[key]
      op = poll_gcp_op(key)
      nap 3 unless op.status == :DONE
      clear_gcp_op(key)
      return op_error?(op) ? op_error_message(op) : nil
    end

    op, scope, scope_value = yield
    return unless op

    op_name = op.is_a?(Hash) ? op.fetch("name") : op.name
    save_gcp_op(key, op_name:, scope: scope || "region", scope_value: scope_value || gcp_region)
    nap 2
  end

  # True once the block finds nothing left to do.
  def converged?(key, &)
    polled = !frame[key].nil?
    if (error = run_op(key, &))
      Clog.emit("private link service GCP operation failed", {private_link_service_gcp_op_failed: {ubid: private_link_service.ubid, key:, error:}})
      nap 15
    end
    !polled
  end

  label def start
    register_deadline("wait", 20 * 60, message: "finish setup")
    nap 10 unless private_link_service.private_subnet.strand.label == "wait"
    hop_ensure_psc_subnet
  end

  label def ensure_psc_subnet
    pending = gcp.nat_subnets_dataset.first(created: false)
    pending ||= allocate_nat_subnet if gcp.nat_subnets_dataset.empty?
    hop_ensure_firewall_rules unless pending

    error = run_op("nat") do
      credential.subnetworks_client.insert(
        project: gcp_project_id,
        region: gcp_region,
        subnetwork_resource: V1::Subnetwork.new(
          name: pending.gce_name,
          description: "PSC NAT subnet of #{private_link_service.ubid}",
          ip_cidr_range: pending.cidr.to_s,
          network: network_url,
          purpose: "PRIVATE_SERVICE_CONNECT",
          stack_type: "IPV4_ONLY",
        ),
      )
    rescue Google::Cloud::AlreadyExistsError
      nil
    rescue Google::Cloud::InvalidArgumentError => e
      nat_subnet_failed(pending, e.message)
    end
    nat_subnet_failed(pending, error) if error

    pending.update(created: true)
    Clog.emit("private link service PSC NAT subnet created", {private_link_service_nat_subnet: {ubid: private_link_service.ubid, cidr: pending.cidr.to_s}})
    hop_ensure_psc_subnet
  end

  def nat_subnet_failed(row, message)
    Clog.emit("private link service PSC NAT subnet refused", {private_link_service_nat_conflict: {ubid: private_link_service.ubid, cidr: row.cidr.to_s, error: message}})
    nap 30 unless message.match?(/conflict|overlap/i)

    strand.stack.first["psc_cidr_conflicts"] = (frame["psc_cidr_conflicts"] || []) + [row.cidr.to_s]
    strand.modified!(:stack)
    row.destroy
    nap 1
  end

  def allocate_nat_subnet
    pool = NetAddr::IPv4Net.parse(PSC_NAT_POOL)
    taken = PrivateLinkServiceGcpNatSubnet.where(gcp_vpc_id: gcp.gcp_vpc_id).select_map(:cidr).map(&:to_s) + (frame["psc_cidr_conflicts"] || [])
    existing = credential.subnetworks_client.list(project: gcp_project_id, region: gcp_region)
      .select { it.network.end_with?("/networks/#{gcp.gcp_vpc.name}") && !it.ip_cidr_range.empty? }
      .map { NetAddr::IPv4Net.parse(it.ip_cidr_range) }
    candidate = (0...pool.subnet_count(PSC_NAT_PREFIX)).lazy.map { pool.nth_subnet(PSC_NAT_PREFIX, it) }
      .find { |net| !taken.include?(net.to_s) && existing.none? { net.rel(it) } }
    fail "No free PSC NAT subnet in #{PSC_NAT_POOL} for #{private_link_service.ubid}" unless candidate

    PrivateLinkServiceGcpNatSubnet.create(private_link_service_gcp_resource_id: gcp.id, gcp_vpc_id: gcp.gcp_vpc_id, cidr: candidate.to_s)
  end

  label def ensure_firewall_rules
    unless gcp.firewall_priority
      used = PrivateLinkServiceGcpResource.where(gcp_vpc_id: gcp.gcp_vpc_id).exclude(firewall_priority: nil).select_map(:firewall_priority)
      slot = FIREWALL_PRIORITIES.find { !used.include?(it) } || fail("No free firewall priority for #{private_link_service.ubid}")
      gcp.update(firewall_priority: slot)
    end

    ports = private_link_service.ports.map { it.target_port.to_s }
    dest_ip_ranges = [private_link_service.private_subnet.net4.to_s]
    ensure_firewall_policy_rule(
      priority: gcp.firewall_priority,
      direction: "INGRESS",
      action: "allow",
      src_ip_ranges: HEALTH_CHECK_RANGES,
      dest_ip_ranges:,
      layer4_configs: [{ip_protocol: "tcp", ports: [ports.first]}],
    )
    # The forwarding rule takes all ports, so this rule is the only port filter.
    ensure_firewall_policy_rule(
      priority: gcp.firewall_priority + 1,
      direction: "INGRESS",
      action: "allow",
      src_ip_ranges: gcp.nat_subnets.select(&:created).map { it.cidr.to_s },
      dest_ip_ranges:,
      layer4_configs: [{ip_protocol: "tcp", ports:}],
    )
    hop_ensure_health_check
  end

  label def ensure_health_check
    done = converged?("hc") do
      next unless gone? { credential.region_health_checks_client.get(project: gcp_project_id, region: gcp_region, health_check: gce_name("hc")) }

      credential.region_health_checks_client.insert(
        project: gcp_project_id,
        region: gcp_region,
        health_check_resource: V1::HealthCheck.new(
          name: gce_name("hc"),
          type: "TCP",
          tcp_health_check: V1::TCPHealthCheck.new(port: private_link_service.ports.first.target_port),
          check_interval_sec: 5,
          timeout_sec: 5,
          healthy_threshold: 2,
          unhealthy_threshold: 2,
        ),
      )
    end
    hop_ensure_health_check unless done
    hop_ensure_negs
  end

  label def ensure_negs
    done = converged?("neg") do
      zone = zones.find { |z| gone? { credential.network_endpoint_groups_client.get(project: gcp_project_id, zone: z, network_endpoint_group: gce_name("neg-#{z}")) } }
      next unless zone

      op = credential.network_endpoint_groups_client.insert(
        project: gcp_project_id,
        zone:,
        network_endpoint_group_resource: V1::NetworkEndpointGroup.new(
          name: gce_name("neg-#{zone}"),
          network_endpoint_type: "GCE_VM_IP",
          network: network_url,
          subnetwork: subnet_url,
        ),
      )
      [op, "zone", zone]
    end
    hop_ensure_negs unless done
    hop_ensure_backend_service
  end

  label def ensure_backend_service
    done = converged?("bs") do
      next unless gone? { credential.region_backend_services_client.get(project: gcp_project_id, region: gcp_region, backend_service: gce_name("bs")) }

      credential.region_backend_services_client.insert(
        project: gcp_project_id,
        region: gcp_region,
        backend_service_resource: V1::BackendService.new(
          name: gce_name("bs"),
          protocol: "TCP",
          load_balancing_scheme: "INTERNAL",
          network: network_url,
          health_checks: ["#{region_path}/healthChecks/#{gce_name("hc")}"],
          connection_draining: V1::ConnectionDraining.new(draining_timeout_sec: 0),
          backends: zones.map { V1::Backend.new(group: neg_url(it), balancing_mode: "CONNECTION") },
        ),
      )
    end
    hop_ensure_backend_service unless done
    hop_ensure_forwarding_rule
  end

  label def ensure_forwarding_rule
    done = converged?("fr") do
      next unless gone? { credential.forwarding_rules_client.get(project: gcp_project_id, region: gcp_region, forwarding_rule: gce_name("fr")) }

      credential.forwarding_rules_client.insert(
        project: gcp_project_id,
        region: gcp_region,
        forwarding_rule_resource: V1::ForwardingRule.new(
          name: gce_name("fr"),
          load_balancing_scheme: "INTERNAL",
          I_p_protocol: "TCP",
          all_ports: true,
          ip_version: "IPV4",
          network: network_url,
          subnetwork: subnet_url,
          backend_service: "#{region_path}/backendServices/#{gce_name("bs")}",
        ),
      )
    end
    hop_ensure_forwarding_rule unless done

    rule = credential.forwarding_rules_client.get(project: gcp_project_id, region: gcp_region, forwarding_rule: gce_name("fr"))
    gcp.update(forwarding_rule_ip: rule.I_p_address)
    hop_ensure_guest_routes
  end

  # A passthrough load balancer delivers packets addressed to the forwarding
  # rule IP, which the guest drops on a dynamic NIC without this route.
  label def ensure_guest_routes
    ip = gcp.forwarding_rule_ip.to_s
    routed = server_vms.select { add_guest_route(it, ip) }
    primary = private_link_service.target_vms.first
    if primary && routed.none? { it.id == primary.id }
      Clog.emit("private link service waiting to add the route on the primary", private_link_service)
      nap 15
    end

    gcp.update(routed_vm_ids: Sequel.pg_array((gcp.routed_vm_ids.to_a | routed.map(&:id)), :uuid))
    hop_ensure_targets
  end

  def add_guest_route(vm, ip)
    netplan = {"network" => {"version" => 2, "vlans" => {USER_NIC => {"routes" => [{"to" => "#{ip}/32", "type" => "local", "table" => 255}]}}}}.to_yaml.delete_prefix("---\n")
    vm.sshable.cmd(<<~SH, ip:, nic: USER_NIC, path: NETPLAN_PATH, stdin: netplan, timeout: 30)
      set -e
      sudo ip route replace local :ip/32 dev :nic table local
      sudo install -m 600 /dev/null :path
      sudo tee :path >/dev/null
      sudo netplan generate || sudo rm -f :path
    SH
    true
  rescue Sshable::SshError, Sshable::SshTimeout, *Sshable::SSH_CONNECTION_ERRORS => e
    Clog.emit("private link service could not add the guest route", {private_link_service_route_failed: {ubid: private_link_service.ubid, vm: vm.ubid, error: e.message}})
    false
  end

  def guest_route?(vm, ip)
    !vm.sshable.cmd("ip -4 -o route show table local :ip/32 dev :nic", ip:, nic: USER_NIC, timeout: 15).strip.empty?
  rescue Sshable::SshError, Sshable::SshTimeout, *Sshable::SSH_CONNECTION_ERRORS
    true
  end

  def remove_guest_route(vm, ip)
    vm.sshable.cmd(<<~SH, ip:, nic: USER_NIC, path: NETPLAN_PATH, timeout: 30)
      sudo ip route del local :ip/32 dev :nic table local || true
      sudo rm -f :path
      sudo netplan generate || true
    SH
  rescue Sshable::SshError, Sshable::SshTimeout, *Sshable::SSH_CONNECTION_ERRORS => e
    Clog.emit("private link service could not remove the guest route", {private_link_service_route_failed: {ubid: private_link_service.ubid, vm: vm.ubid, error: e.message}})
  end

  def neg_endpoints(zone)
    credential.network_endpoint_groups_client
      .list_network_endpoints(project: gcp_project_id, zone:, network_endpoint_group: gce_name("neg-#{zone}"))
      .map { [it.network_endpoint.instance.split("/").last, it.network_endpoint.ip_address] }
  end

  # Only the primary is a target: attach it first, then detach the rest.
  label def ensure_targets
    vm = private_link_service.target_vms.first
    unless vm&.private_ipv4 && vm.vm_gcp_resource
      Clog.emit("private link service waiting for the primary", private_link_service)
      nap 10
    end
    desired = [vm.name, vm.private_ipv4.to_s]
    desired_zone = vm_zone(vm)

    done = converged?("targets") do
      actual = zones.to_h { [it, neg_endpoints(it)] }
      client = credential.network_endpoint_groups_client
      if !actual.fetch(desired_zone).include?(desired)
        op = client.attach_network_endpoints(
          project: gcp_project_id,
          zone: desired_zone,
          network_endpoint_group: gce_name("neg-#{desired_zone}"),
          network_endpoint_groups_attach_endpoints_request_resource: V1::NetworkEndpointGroupsAttachEndpointsRequest.new(
            network_endpoints: [V1::NetworkEndpoint.new(instance: desired[0], ip_address: desired[1])],
          ),
        )
        [op, "zone", desired_zone]
      elsif (zone, stale = actual.map { |z, endpoints| [z, endpoints - [desired]] }.find { |_, endpoints| !endpoints.empty? })
        op = client.detach_network_endpoints(
          project: gcp_project_id,
          zone:,
          network_endpoint_group: gce_name("neg-#{zone}"),
          network_endpoint_groups_detach_endpoints_request_resource: V1::NetworkEndpointGroupsDetachEndpointsRequest.new(
            network_endpoints: stale.map { |instance, ip_address| V1::NetworkEndpoint.new(instance:, ip_address:) },
          ),
        )
        [op, "zone", zone]
      end
    end
    hop_ensure_targets unless done

    gcp.update(registered_target_vm_ids: Sequel.pg_array([vm.id], :uuid))
    hop_ensure_service_attachment
  end

  def nat_subnet_urls
    gcp.nat_subnets_dataset.where(created: true).all.map { "#{region_path}/subnetworks/#{it.gce_name}" }
  end

  # Created closed: nothing is accepted until the owner approves a consumer.
  label def ensure_service_attachment
    done = converged?("sa") do
      next if gcp.fetch_service_attachment

      credential.service_attachments_client.insert(
        project: gcp_project_id,
        region: gcp_region,
        service_attachment_resource: V1::ServiceAttachment.new(
          name: gcp.service_attachment_name,
          connection_preference: "ACCEPT_MANUAL",
          nat_subnets: nat_subnet_urls,
          target_service: "#{region_path}/forwardingRules/#{gce_name("fr")}",
          enable_proxy_protocol: false,
          reconcile_connections: true,
        ),
      )
    end
    hop_ensure_service_attachment unless done

    gcp.update(service_attachment_uri: "#{region_path}/serviceAttachments/#{gcp.service_attachment_name}")
    hop_ensure_service_attachment_config
  end

  label def ensure_service_attachment_config
    done = converged?("sa_patch") do
      attachment = gcp.fetch_service_attachment
      normalize = PrivateLinkServiceGcpResource.method(:normalize)
      actual_accept = attachment.consumer_accept_lists.map { [normalize.call([it.endpoint_url, it.network_url, it.project_id_or_num].find { |v| !v.empty? }), (gcp.consumer_type == "endpoint") ? 1 : it.connection_limit] }.sort
      next if attachment.connection_preference == "ACCEPT_MANUAL" &&
        actual_accept == gcp.accept_entries.sort &&
        attachment.consumer_reject_lists.map(&normalize).sort == gcp.consumer_reject_list.to_a.sort &&
        attachment.nat_subnets.map(&normalize).sort == nat_subnet_urls.sort

      credential.compute_rest_patch(
        "#{region_path}/serviceAttachments/#{gcp.service_attachment_name}",
        {
          "fingerprint" => attachment.fingerprint,
          "connectionPreference" => "ACCEPT_MANUAL",
          "reconcileConnections" => true,
          "consumerAcceptLists" => gcp.desired_accept_lists,
          "consumerRejectLists" => gcp.desired_reject_lists,
          "natSubnets" => nat_subnet_urls.map { PrivateLinkServiceGcpResource::COMPUTE_URL_PREFIX + it },
        },
      )
    end
    hop_ensure_service_attachment_config unless done

    Clog.emit("private link service reconciled", private_link_service)
    hop_wait
  end

  label def wait
    when_reconcile_set? do
      decr_reconcile
      register_deadline("wait", 20 * 60, message: "finish reconciling")
      hop_ensure_psc_subnet
    end

    when_update_permissions_set? do
      decr_update_permissions
      register_deadline("wait", 10 * 60, message: "finish updating permissions")
      hop_ensure_service_attachment_config
    end

    hop_reconcile_connections
  end

  # Also the periodic check: connection mirror, NAT capacity, guest routes.
  label def reconcile_connections
    decr_reconcile_connections
    endpoints = gcp.refresh_connections

    if gcp.consumer_type == "endpoint"
      live = gcp.connections.map(&:endpoint_url)
      kept = gcp.accept_entries.select { |value, _| live.include?(value) }
      if kept.size != gcp.accept_entries.size
        gcp.update(consumer_accept_list: Sequel.pg_jsonb_wrap(kept.map { |value, connection_limit| {"value" => value, "connection_limit" => connection_limit} }))
        hop_ensure_service_attachment_config
      end
    end

    used = endpoints.sum { [it.nat_ips.size, 1].max }
    capacity = PSC_NAT_USABLE * gcp.nat_subnets_dataset.where(created: true).count
    if used >= capacity - PSC_NAT_HEADROOM
      Clog.emit("private link service growing its PSC NAT range", {private_link_service_nat_growth: {ubid: private_link_service.ubid, used:, capacity:}})
      allocate_nat_subnet
      hop_ensure_psc_subnet
    end

    ip = gcp.forwarding_rule_ip.to_s
    hop_ensure_guest_routes unless server_vms.all? { guest_route?(it, ip) }

    nap_hop(REFRESH_SECONDS, :wait)
  end

  label def destroy
    decr_destroy
    register_deadline(nil, 20 * 60, message: "finish destroying")
    hop_delete_service_attachment
  end

  def delete_unless_gone
    yield
  rescue Google::Cloud::NotFoundError
    nil
  end

  label def delete_service_attachment
    done = converged?("del") do
      delete_unless_gone { credential.service_attachments_client.delete(project: gcp_project_id, region: gcp_region, service_attachment: gcp.service_attachment_name) }
    end
    hop_delete_service_attachment unless done
    hop_delete_forwarding_rule
  end

  label def delete_forwarding_rule
    done = converged?("del") do
      delete_unless_gone { credential.forwarding_rules_client.delete(project: gcp_project_id, region: gcp_region, forwarding_rule: gce_name("fr")) }
    end
    hop_delete_forwarding_rule unless done
    hop_delete_backend_service
  end

  label def delete_backend_service
    done = converged?("del") do
      delete_unless_gone { credential.region_backend_services_client.delete(project: gcp_project_id, region: gcp_region, backend_service: gce_name("bs")) }
    end
    hop_delete_backend_service unless done
    hop_delete_negs
  end

  label def delete_negs
    done = converged?("del") do
      found = nil
      zones.each do |zone|
        op = delete_unless_gone { credential.network_endpoint_groups_client.delete(project: gcp_project_id, zone:, network_endpoint_group: gce_name("neg-#{zone}")) }
        next unless op

        found = [op, "zone", zone]
        break
      end
      found
    end
    hop_delete_negs unless done
    hop_remove_guest_routes
  end

  label def remove_guest_routes
    if (ip = gcp.forwarding_rule_ip)
      Vm.where(id: gcp.routed_vm_ids.to_a).all.each { remove_guest_route(it, ip.to_s) }
    end
    gcp.update(routed_vm_ids: Sequel.pg_array([], :uuid))
    hop_delete_health_check
  end

  label def delete_health_check
    done = converged?("del") do
      delete_unless_gone { credential.region_health_checks_client.delete(project: gcp_project_id, region: gcp_region, health_check: gce_name("hc")) }
    end
    hop_delete_health_check unless done
    hop_delete_firewall_rules
  end

  label def delete_firewall_rules
    if (priority = gcp.firewall_priority)
      remove_firewall_policy_rule(priority)
      remove_firewall_policy_rule(priority + 1)
    end
    hop_delete_psc_subnets
  end

  label def delete_psc_subnets
    done = converged?("del") do
      op = nil
      gcp.nat_subnets.each do |row|
        op = delete_unless_gone { credential.subnetworks_client.delete(project: gcp_project_id, region: gcp_region, subnetwork: row.gce_name) }
        break if op

        row.destroy
      end
      op
    end
    hop_delete_psc_subnets unless done

    Clog.emit("private link service destroyed", private_link_service)
    private_link_service.destroy
    pop "private link service destroyed"
  end
end
