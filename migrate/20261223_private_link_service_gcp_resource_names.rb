# frozen_string_literal: true

Sequel.migration do
  change do
    # The names of the service's regional GCP resources, recorded when the
    # row is made, so each is always addressed by what it was created as.
    alter_table(:private_link_service_gcp_resource) do
      add_column :health_check_name, :text, collate: '"C"', null: false
      add_column :backend_service_name, :text, collate: '"C"', null: false
      add_column :forwarding_rule_name, :text, collate: '"C"', null: false
    end
  end
end
