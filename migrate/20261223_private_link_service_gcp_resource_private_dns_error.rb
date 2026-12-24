# frozen_string_literal: true

Sequel.migration do
  change do
    # Why GCP refused the service's private DNS domain
    # (private_link_service.private_dns_name), when it did. GCP checks the
    # ownership of the domain; nothing is published for it here.
    alter_table(:private_link_service_gcp_resource) do
      add_column :private_dns_error, :text, collate: '"C"'
    end
  end
end
