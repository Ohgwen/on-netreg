//! The (singleton, id=1) LDAP/FreeIPA directory connection and attribute
//! mapping, editable from the webapp's Settings > LDAP page. Mirrors
//! `config::LdapConfig` field-for-field; see `settings::load_ldap` for how
//! config.yaml overlays on top of this row.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "ldap_settings")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: u32,

    pub url: String,
    pub bind_dn: String,
    pub bind_password_encrypted: String,
    pub base_dn: String,
    pub start_tls: bool,
    pub insecure_skip_verify: bool,
    pub user_filter: String,
    pub username_attr: String,
    pub display_name_attr: String,
    pub mail_attr: String,
    /// Stored as whole seconds (unlike Go's time.Duration/nanoseconds).
    pub timeout_secs: i64,

    pub phone_attr: String,
    pub mobile_attr: String,
    pub title_attr: String,
    pub department_attr: String,
    pub street_attr: String,
    pub city_attr: String,
    pub state_attr: String,
    pub postal_code_attr: String,
    pub manager_attr: String,
    pub memberof_attr: String,

    pub hosts_base_dn: String,
    pub host_object_class: String,
    pub host_fqdn_attr: String,
    pub host_macaddress_attr: String,
    pub host_description_attr: String,
    pub host_memberof_attr: String,

    pub web_url: String,
    pub cache_sync_interval_secs: i64,

    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

impl Default for Model {
    fn default() -> Self {
        let zero = super::zero_time();
        Model {
            id: 0,
            url: String::new(),
            bind_dn: String::new(),
            bind_password_encrypted: String::new(),
            base_dn: String::new(),
            start_tls: false,
            insecure_skip_verify: false,
            user_filter: String::new(),
            username_attr: String::new(),
            display_name_attr: String::new(),
            mail_attr: String::new(),
            timeout_secs: 0,
            phone_attr: String::new(),
            mobile_attr: String::new(),
            title_attr: String::new(),
            department_attr: String::new(),
            street_attr: String::new(),
            city_attr: String::new(),
            state_attr: String::new(),
            postal_code_attr: String::new(),
            manager_attr: String::new(),
            memberof_attr: String::new(),
            hosts_base_dn: String::new(),
            host_object_class: String::new(),
            host_fqdn_attr: String::new(),
            host_macaddress_attr: String::new(),
            host_description_attr: String::new(),
            host_memberof_attr: String::new(),
            web_url: String::new(),
            cache_sync_interval_secs: 0,
            created_at: zero,
            updated_at: zero,
        }
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
