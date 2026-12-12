# frozen_string_literal: true

require_relative "../model"

class PrivateLinkServiceGcpNatSubnet < Sequel::Model
  many_to_one :private_link_service_gcp_resource, read_only: true

  def gce_name
    "#{private_link_service_gcp_resource.name_prefix}-nat-#{cidr.to_s.tr("./", "-")}"
  end
end
