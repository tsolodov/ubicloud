# frozen_string_literal: true

Sequel.migration do
  change do
    create_table(:private_link_service_gcp_resource) do
      foreign_key :id, :private_link_service, type: :uuid, primary_key: true, on_delete: :cascade
      foreign_key :gcp_vpc_id, :gcp_vpc, type: :uuid, null: false
      column :firewall_priority, :integer
      column :forwarding_rule_ip, :inet
      column :service_attachment_uri, :text, collate: '"C"'
      column :registered_target_vm_ids, "uuid[]", null: false, default: Sequel.lit("'{}'::uuid[]")
      column :routed_vm_ids, "uuid[]", null: false, default: Sequel.lit("'{}'::uuid[]")
      column :consumer_type, :text, collate: '"C"', null: false, default: "endpoint"
      column :consumer_accept_list, :jsonb, null: false, default: Sequel.lit("'[]'::jsonb")
      column :consumer_reject_list, "text[]", collate: '"C"', null: false, default: Sequel.lit("'{}'::text[]")

      unique [:gcp_vpc_id, :firewall_priority]
      constraint(:pls_gcp_consumer_type, consumer_type: %w[project network endpoint])
      constraint(:pls_gcp_firewall_priority_range, Sequel.lit("firewall_priority % 2 = 0 AND firewall_priority BETWEEN 9000 AND 9998"))
    end

    create_table(:private_link_service_gcp_nat_subnet) do
      column :id, :uuid, primary_key: true, default: Sequel.function(:gen_random_ubid_uuid, 474) # UBID.to_base32_n("et") => 474
      foreign_key :private_link_service_gcp_resource_id, :private_link_service_gcp_resource, type: :uuid, null: false, on_delete: :cascade
      foreign_key :gcp_vpc_id, :gcp_vpc, type: :uuid, null: false
      column :cidr, :cidr, null: false
      column :created, :boolean, null: false, default: false

      unique [:gcp_vpc_id, :cidr]
    end

    create_table(:private_link_service_gcp_connection) do
      column :id, :uuid, primary_key: true, default: Sequel.function(:gen_random_ubid_uuid, 474) # UBID.to_base32_n("et") => 474
      foreign_key :private_link_service_gcp_resource_id, :private_link_service_gcp_resource, type: :uuid, null: false, on_delete: :cascade
      column :psc_connection_id, :text, collate: '"C"', null: false
      column :endpoint_url, :text, collate: '"C"', null: false
      column :endpoint_name_url, :text, collate: '"C"'
      column :consumer_network, :text, collate: '"C"'
      column :status, :text, collate: '"C"', null: false
      column :refreshed_at, :timestamptz, null: false, default: Sequel::CURRENT_TIMESTAMP

      unique [:private_link_service_gcp_resource_id, :psc_connection_id]
    end
  end
end
