# frozen_string_literal: true

Sequel.migration do
  change do
    # The subnetwork's name at GCP, recorded when the row is made, so the
    # subnet is always addressed by what it was created as.
    alter_table(:private_link_service_gcp_nat_subnet) do
      add_column :name, :text, collate: '"C"', null: false
      add_unique_constraint [:gcp_vpc_id, :name]
    end
  end
end
