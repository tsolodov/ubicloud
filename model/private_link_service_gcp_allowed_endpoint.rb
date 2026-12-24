# frozen_string_literal: true

require_relative "../model"

# A consumer the owner approved: an endpoint, project or VPC network, as its
# kind says. An endpoint approved by PSC connection ID has no value until
# the connection with that ID is found.
class PrivateLinkServiceGcpAllowedEndpoint < Sequel::Model
  many_to_one :private_link_service_gcp_resource, read_only: true

  # The list the owner manages the row in: a key of
  # PrivateLinkServiceGcpResource::CONSUMER_WAYS.
  def way
    psc_connection_id ? "psc_connection" : kind
  end

  def matched?
    !value.nil?
  end
end
