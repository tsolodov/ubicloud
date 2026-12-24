# frozen_string_literal: true

require_relative "../model"

class PrivateLinkServiceGcpResource < Sequel::Model
  many_to_one :private_link_service, key: :id, read_only: true
  many_to_one :gcp_vpc, read_only: true
  one_to_many :nat_subnets, class: :PrivateLinkServiceGcpNatSubnet, order: :cidr, read_only: true
  one_to_many :allowed_endpoints, class: :PrivateLinkServiceGcpAllowedEndpoint, order: :position, read_only: true

  plugin :association_dependencies, nat_subnets: :destroy, allowed_endpoints: :destroy
  plugin ResourceMethods, referencing: UBID::TYPE_PRIVATE_LINK_SERVICE

  # The ways an owner names consumers, each a list of its own, and the kind
  # of row each is stored as. A PSC connection ID is another way to name an
  # endpoint. A service accepts consumers of one kind, as a GCP accept list
  # does: endpoints (named either way, or both), or projects, or networks.
  CONSUMER_WAYS = {"psc_connection" => "endpoint", "endpoint" => "endpoint", "project" => "project", "network" => "network"}.freeze
  COMPUTE_URL_PREFIX = "https://www.googleapis.com/compute/v1/"
  DEFAULT_CONNECTION_LIMIT = 10
  CONSUMER_LABELS = {"psc_connection" => "PSC connection", "endpoint" => "PSC endpoint", "project" => "project", "network" => "VPC network"}.freeze
  KIND_LABELS = {"endpoint" => "PSC endpoints and PSC connection IDs", "project" => "projects", "network" => "VPC networks"}.freeze
  ENDPOINT_WITH_ID = %r{/forwardingRules/\d+\z}
  PSC_CONNECTION_ID = /\A\d{1,20}\z/
  CONSUMER_PATTERNS = {
    "endpoint" => %r{\Aprojects/[^/]+/regions/[^/]+/forwardingRules/[^/]+\z},
    # A project ID, not its number: connections are matched by the project in
    # the endpoint's path, which carries the ID.
    "project" => /\A[a-z][a-z0-9-]{4,28}[a-z0-9]\z/,
    "network" => %r{\Aprojects/[^/]+/global/networks/[^/]+\z},
  }.freeze

  # What a service may expose when its project sets nothing else:
  # PostgreSQL and PgBouncer.
  DEFAULT_ALLOWED_PORTS = [5432, 6432].freeze

  # A DNS domain of at least two labels, as GCP's domainNames takes it minus
  # the trailing dot.
  DNS_DOMAIN = /\A(?=.{1,253}\z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\z/

  # The stored form of a domain the owner typed: lower case, no trailing
  # dot; nil when blank. It may be written as the wildcard it stands for
  # (*.p.example.com), which is kept as typed, like the name of an AWS
  # service. Only the shape is checked. Whether the domain may be used is
  # GCP's call, made when the attachment is created.
  def self.normalize_private_dns_name(value)
    name = value.to_s.strip.downcase.delete_suffix(".")
    return if name.empty?
    unless DNS_DOMAIN.match?(name.delete_prefix("*."))
      fail Validation::ValidationFailed.new("private_dns_name" => "Must be a DNS domain such as us-east4.p.example.com or *.us-east4.p.example.com")
    end
    name
  end

  # The names a new service's health check, backend service and forwarding
  # rule get, for the columns of the same names. They are stored when the
  # row is made and read from there afterwards, never derived again.
  # ubid is the service's, which this row shares.
  def self.initial_names(ubid)
    prefix = name_prefix_for(ubid)
    {health_check_name: "#{prefix}-hc", backend_service_name: "#{prefix}-bs", forwarding_rule_name: "#{prefix}-fr"}
  end

  # The ports a project's services may expose to consumers, from its
  # private_link_service_gcp_allowed_ports feature flag. The forwarding rule
  # takes every port, so this list is what keeps SSH and other ports of the
  # server out of reach. Anything but a list of port numbers falls back to
  # the default, and an empty list exposes nothing.
  def self.allowed_ports(project)
    ports = project.get_ff_private_link_service_gcp_allowed_ports
    return DEFAULT_ALLOWED_PORTS unless ports.is_a?(Array) && ports.all? { it.is_a?(Integer) && it.between?(1, 65535) }

    ports.uniq.sort
  end

  # The service's ports its project allows, checked again on every
  # reconcile, since the allowed list can change after the service is made.
  def exposed_ports
    private_link_service.ports.map(&:target_port) & self.class.allowed_ports(private_link_service.project)
  end

  def self.normalize(value)
    value.to_s.strip.delete_prefix(COMPUTE_URL_PREFIX)
  end

  # What the names of a service's GCP resources start with, a suffix
  # following: psc-<last 20 of the ubid>.
  def self.name_prefix_for(ubid)
    "psc-#{ubid[-20..]}"
  end

  def name_prefix
    self.class.name_prefix_for(ubid)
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

  # Once the attachment exists its URI is stored, and the name is read from
  # there, so a service keeps the attachment it was created with whatever
  # the naming rule becomes. Until then it is the rule's name: the whole
  # ubid, since consumers see it in the URI they connect to.
  def service_attachment_name
    service_attachment_uri&.split("/")&.last || "psc-#{ubid}"
  end

  # The domain to create the attachment with: GCP's form, with the trailing
  # dot. Nil without a domain and once GCP has refused it.
  # The service's private_dns_name without its wildcard: GCP takes a domain
  # and names the records in it after the consumer endpoints.
  def private_dns_domain
    private_link_service.private_dns_domain
  end

  def attachment_dns_domain
    "#{private_dns_domain}." if private_dns_name && !private_dns_error
  end

  def private_dns_name
    private_link_service.private_dns_name
  end

  # nil without a domain; "failed" when GCP refused it or the attachment
  # exists without it, "active" once the attachment carries it, "pending"
  # until the attachment is created.
  def private_dns_state
    return unless private_dns_name
    return "failed" if private_dns_error

    service_attachment_uri ? "active" : "pending"
  end

  # What the owner approved: [value, connection limit]. A PSC connection ID
  # not matched to an endpoint yet has no value and is left out; endpoints
  # have no limit. What GCP is told to accept is worked out from these and
  # the connections, by reconcile_accept_list.
  def accept_entries
    allowed_endpoints.select(&:matched?).map { [it.value, it.connection_limit] }
  end

  def accept_values
    accept_entries.map(&:first)
  end

  def fetch_service_attachment
    credential.service_attachments_client.get(project: gcp_project_id, region: gcp_region, service_attachment: service_attachment_name)
  rescue Google::Cloud::NotFoundError
    nil
  end

  # The kind of consumer the service accepts now; nil while nothing is
  # approved, when any kind may be chosen.
  def consumer_kind
    allowed_endpoints.first&.kind
  end

  # The approved rows of one way, in the owner's order.
  def allowed_by(way)
    allowed_endpoints.select { it.way == way }
  end

  # Sets the consumers named in each way given, as {way => entries},
  # replacing those ways' lists and leaving the others alone. Nothing is
  # asked of GCP here: respirate applies the lists and matches PSC
  # connection IDs.
  # Entries:
  #   psc_connection: [PSC connection ID, description]. Stored as an endpoint
  #             without a value until reconcile_accept_list finds the
  #             connection with that ID and stores its endpoint, which is
  #             then kept, so an ID is looked up once.
  #   endpoint: [endpoint, description]. The endpoint is its ID path
  #             (projects/<p>/regions/<r>/forwardingRules/<id>, the
  #             selfLinkWithId the attachment matches on) and may be approved
  #             before it connects.
  #   project:  [project ID, connection_limit, description]
  #   network:  [projects/<p>/global/networks/<n>, connection_limit, description]
  # keys names, per way, the field validation errors are reported under.
  def update_consumer_access(lists, keys: {})
    unless (unknown = lists.keys - CONSUMER_WAYS.keys).empty?
      fail Validation::ValidationFailed.new(keys[unknown.first] || "consumer_access" => "Consumers are accepted by: #{CONSUMER_WAYS.keys.join(", ")}")
    end

    replaced = allowed_endpoints.select { lists.key?(it.way) }
    rows = allowed_endpoints.group_by(&:way).transform_values { |list| list.map { it.values.slice(:psc_connection_id, :value, :connection_limit, :connected, :status, :description) } }
    # In the order of CONSUMER_WAYS, so the endpoints are checked against
    # the PSC connection IDs as they will be.
    (CONSUMER_WAYS.keys & lists.keys).each do |way|
      rows[way] = consumer_rows(way, lists[way], rows, keys[way] || "consumer_access")
    end
    # One kind per service. A request may change kind by emptying the lists
    # of the old kind along with filling the new one.
    kinds = rows.reject { |_, list| list.empty? }.keys.map { CONSUMER_WAYS[it] }.uniq
    if kinds.size > 1
      added = lists.keys.find { !rows[it].empty? }
      has = (kinds - [CONSUMER_WAYS[added]]).map { KIND_LABELS[it] }.join(" and ")
      fail Validation::ValidationFailed.new(keys[added] || "consumer_access" => "A service accepts consumers of one kind: PSC endpoints (by endpoint or PSC connection ID), projects or VPC networks. This one has #{has}, so #{KIND_LABELS[CONSUMER_WAYS[added]]} cannot be added; empty the other lists first, or in the same request")
    end
    if rows.sum { |_, list| list.size } > 5000
      fail Validation::ValidationFailed.new(keys[lists.keys.first] || "consumer_access" => "At most 5000 accepted entries")
    end

    DB.transaction do
      # The rows carry nothing worth archiving, so skip the destroy hooks.
      allowed_endpoints_dataset.where(id: replaced.map(&:id)).delete(force: true)
      # Every row with every column: multi_insert takes the columns of the first.
      blank = {psc_connection_id: nil, value: nil, connection_limit: nil}
      inserts = lists.keys.flat_map do |way|
        rows[way].each_with_index.map { |row, position| blank.merge(row, private_link_service_gcp_resource_id: id, kind: CONSUMER_WAYS[way], position:) }
      end
      PrivateLinkServiceGcpAllowedEndpoint.multi_insert(inserts)
      associations.delete(:allowed_endpoints)
      private_link_service.incr_update_permissions
    end
  end

  # The rows one way's entries make, validated. rows holds the lists as
  # they stand, by way; a value the way already has keeps what respirate
  # saw of it.
  def consumer_rows(way, entries, rows, key)
    kind = CONSUMER_WAYS.fetch(way)
    entries = entries.map { |value, *rest| [self.class.normalize(value), *rest] }.reject { |value, *| value.empty? }
    descriptions = entries.map { it.last.to_s.strip }
    unless descriptions.all? { it.match?(Validation::AWS_VPC_ENDPOINT_DESCRIPTION) }
      fail Validation::ValidationFailed.new(key => "A description is one line of at most 255 printable characters")
    end

    inputs = entries.map(&:first)
    current = rows[way] || []
    made = case way
    when "psc_connection"
      unless (bad = inputs.grep_v(PSC_CONNECTION_ID)).empty?
        fail Validation::ValidationFailed.new(key => "A PSC connection ID is a number: #{bad.join(", ")}")
      end
      unless inputs.uniq.size == inputs.size
        fail Validation::ValidationFailed.new(key => "Each PSC connection can be listed once; repeated: #{inputs.tally.select { |_, n| n > 1 }.keys.join(", ")}")
      end
      # An ID matched before keeps its endpoint.
      known = current.to_h { [it[:psc_connection_id], it] }
      inputs.zip(descriptions).map do |id, description|
        {psc_connection_id: id, value: known.dig(id, :value), connected: known.dig(id, :connected) || false, status: known.dig(id, :status), description:}
      end
    when "endpoint"
      unless (by_id = inputs.grep(PSC_CONNECTION_ID)).empty?
        fail Validation::ValidationFailed.new(key => "#{by_id.join(", ")} is a PSC connection ID, not an endpoint; list it under PSC connection IDs or give the endpoint")
      end
      unless (by_name = inputs.grep(CONSUMER_PATTERNS["endpoint"]).grep_v(ENDPOINT_WITH_ID)).empty?
        fail Validation::ValidationFailed.new(key => "Give the endpoint by its ID, as projects/<project>/regions/<region>/forwardingRules/<endpoint ID> (its selfLinkWithId), not by its name: #{by_name.join(", ")}")
      end
      # An endpoint found from a PSC connection ID is that entry's.
      by_psc = (rows["psc_connection"] || []).select { inputs.include?(it[:value]) }
      unless by_psc.empty?
        fail Validation::ValidationFailed.new(key => "Already approved by PSC connection ID #{by_psc.map { it[:psc_connection_id] }.join(", ")}: #{by_psc.map { it[:value] }.join(", ")}")
      end
      known = current.to_h { [it[:value], it] }
      inputs.zip(descriptions).map do |value, description|
        {value:, connected: known.dig(value, :connected) || false, status: known.dig(value, :status), description:}
      end
    else
      known = current.to_h { [it[:value], it] }
      entries.zip(descriptions).map do |(value, limit, _), description|
        {value:, connection_limit: limit.to_s.strip.empty? ? DEFAULT_CONNECTION_LIMIT : Integer(limit.to_s, 10, exception: false) || 0, connected: known.dig(value, :connected) || false, status: known.dig(value, :status), description:}
      end
    end

    values = made.filter_map { it[:value] }
    unless values.uniq.size == values.size
      fail Validation::ValidationFailed.new(key => "Each #{CONSUMER_LABELS[kind]} can be listed once; repeated: #{values.tally.select { |_, n| n > 1 }.keys.join(", ")}")
    end
    bad = values.grep_v(CONSUMER_PATTERNS.fetch(kind))
    fail Validation::ValidationFailed.new(key => "Not a valid #{CONSUMER_LABELS[kind]}: #{bad.join(", ")}") unless bad.empty?
    unless kind == "endpoint" || made.all? { it[:connection_limit].between?(1, 1000) }
      fail Validation::ValidationFailed.new(key => "Connection limit must be between 1 and 1000")
    end
    made
  end

  # Run by respirate with the service attachment's connected endpoints, as
  # just read from GCP. Joins them to the approved rows, the way the AWS
  # service joins its connections to its allowed endpoints, and returns the
  # endpoints GCP should accept, as sorted ID paths. GCP is only ever given
  # endpoints that exist: a row that matches no connection, because its
  # endpoint, project, network or PSC connection ID does not exist or has
  # not connected, is skipped and changes nothing at GCP, and a connection
  # that matches no row is left out, so GCP keeps it pending.
  #   endpoint row: the connection with that endpoint, or with that PSC
  #                 connection ID, whose endpoint is then stored on the row
  #                 so the ID is looked up once.
  #   project row:  connections whose endpoint is in that project.
  #   network row:  connections from that consumer network.
  # A project or network row accepts up to its connection_limit, accepted
  # connections first so that a new one never pushes an old one out.
  # connected and status on a row say what matched it at this reading.
  def reconcile_accept_list(connected_endpoints)
    connections = connected_endpoints.map do
      endpoint = self.class.normalize(it.endpoint_with_id.empty? ? it.endpoint : it.endpoint_with_id)
      {psc_connection_id: it.psc_connection_id.to_s, endpoint:, status: it.status.to_s, project: endpoint[%r{\Aprojects/([^/]+)/}, 1], network: self.class.normalize(it.consumer_network)}
    end
    connections = connections.sort_by { [(it[:status] == "ACCEPTED") ? 0 : 1, it[:psc_connection_id]] }
    taken = allowed_endpoints.filter_map(&:value)
    accepted = []
    allowed_endpoints.each do |row|
      matches = case row.kind
      when "endpoint"
        connections.select { row.matched? ? it[:endpoint] == row.value : it[:psc_connection_id] == row.psc_connection_id && !taken.include?(it[:endpoint]) }.first(1)
      when "project" then connections.select { it[:project] == row.value }.first(row.connection_limit)
      else connections.select { it[:network] == row.value }.first(row.connection_limit)
      end
      status = if row.kind == "endpoint"
        matches.first&.fetch(:status)
      elsif !matches.empty?
        "#{matches.size} accepted"
      end
      changes = {connected: !matches.empty?, status:}
      if !row.matched? && (found = matches.first)
        changes[:value] = found[:endpoint]
        taken << found[:endpoint]
      end
      row.update(changes) unless changes.all? { |column, value| row[column] == value }
      accepted.concat(matches.map { it[:endpoint] })
    end
    associations.delete(:allowed_endpoints)
    accepted.uniq.sort
  end

  # Endpoints approved as endpoints. connected says the endpoint was among
  # the service's connections when respirate last looked; status is that
  # connection's status at GCP then, nil if it was not there.
  def approved_endpoints
    allowed_by("endpoint").map do
      {endpoint: it.value, connected: it.connected, status: it.status, description: it.description}
    end
  end

  # Endpoints approved by PSC connection ID. state is "matched" with the
  # endpoint found for the ID, which GCP accepts, or "unmatched" while
  # respirate has found no connection with that ID, when nothing is
  # accepted for it.
  def approved_psc_connections
    allowed_by("psc_connection").map do
      {psc_connection_id: it.psc_connection_id, state: it.matched? ? "matched" : "unmatched", endpoint: it.value, connected: it.connected, status: it.status, description: it.description}
    end
  end

  def approved_projects
    allowed_by("project").map { {project: it.value, connection_limit: it.connection_limit, connected: it.connected, status: it.status, description: it.description} }
  end

  def approved_networks
    allowed_by("network").map { {network: it.value, connection_limit: it.connection_limit, connected: it.connected, status: it.status, description: it.description} }
  end
end
