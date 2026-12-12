# frozen_string_literal: true

require_relative "../model"

class PrivateLinkServiceGcpConnection < Sequel::Model
  many_to_one :private_link_service_gcp_resource, read_only: true

  def consumer_project
    endpoint_url[%r{projects/([^/]+)/}, 1]
  end

  def endpoint_name
    endpoint_name_url.to_s.split("/").last
  end
end
