# frozen_string_literal: true

require_relative "../model"

class PrivateLinkServiceGcpNatSubnet < Sequel::Model
  many_to_one :private_link_service_gcp_resource, read_only: true

  # The name a new subnet gets. It is stored in the name column when the row
  # is made and read from there afterwards, never derived again.
  def self.name_for(gcp_resource, cidr)
    "#{gcp_resource.name_prefix}-nat-#{cidr.to_s.tr("./", "-")}"
  end
end
