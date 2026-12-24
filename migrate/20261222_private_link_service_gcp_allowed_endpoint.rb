# frozen_string_literal: true

Sequel.migration do
  up do
    # One row per consumer the owner approved, of any kind: a service is
    # not held to one kind, so consumer_type goes. An endpoint approved by
    # PSC connection ID has no value until respirate finds the connection
    # with that ID. This is the only
    # record of consumers: what respirate sees of an approved endpoint's
    # connection is kept on its row, and there is no reject list.
    create_table(:private_link_service_gcp_allowed_endpoint) do
      column :id, :uuid, primary_key: true, default: Sequel.function(:gen_random_ubid_uuid, 474) # UBID.to_base32_n("et") => 474
      foreign_key :private_link_service_gcp_resource_id, :private_link_service_gcp_resource, type: :uuid, null: false, on_delete: :cascade
      column :position, :integer, null: false
      column :kind, :text, collate: '"C"', null: false
      column :value, :text, collate: '"C"'
      column :psc_connection_id, :text, collate: '"C"'
      column :connection_limit, :integer
      column :description, :text, null: false, default: ""
      column :connected, :boolean, null: false, default: false
      column :status, :text, collate: '"C"'

      unique [:private_link_service_gcp_resource_id, :value], name: :pls_gcp_allowed_endpoint_value_key
      unique [:private_link_service_gcp_resource_id, :psc_connection_id], name: :pls_gcp_allowed_endpoint_psc_connection_id_key
      constraint(:pls_gcp_allowed_endpoint_kind, kind: %w[endpoint project network])
      constraint(:pls_gcp_allowed_endpoint_psc_connection, Sequel.lit("psc_connection_id IS NULL OR kind = 'endpoint'"))
      constraint(:pls_gcp_allowed_endpoint_identified, Sequel.lit("value IS NOT NULL OR psc_connection_id IS NOT NULL"))
      constraint(:pls_gcp_allowed_endpoint_limit, Sequel.lit("connection_limit BETWEEN 1 AND 1000"))
    end

    alter_table(:private_link_service_gcp_resource) do
      drop_column :consumer_accept_list
      drop_column :consumer_reject_list
      drop_column :consumer_type
    end

    drop_table(:private_link_service_gcp_connection)
  end

  down do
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

    alter_table(:private_link_service_gcp_resource) do
      add_column :consumer_accept_list, :jsonb, null: false, default: Sequel.lit("'[]'::jsonb")
      add_column :consumer_reject_list, "text[]", collate: '"C"', null: false, default: Sequel.lit("'{}'::text[]")
      add_column :consumer_type, :text, collate: '"C"', null: false, default: "endpoint"
      add_constraint(:pls_gcp_consumer_type, consumer_type: %w[project network endpoint])
    end
    drop_table(:private_link_service_gcp_allowed_endpoint)
  end
end
