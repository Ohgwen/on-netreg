//! Loads the dashboard's HTML templates, embedded in the binary so it stays
//! self-contained.

use minijinja::Environment;
use serde::Serialize;

use super::AppError;

pub struct Templates {
    env: Environment<'static>,
}

macro_rules! page {
    ($env:expr, $name:literal) => {
        $env.add_template($name, include_str!(concat!("templates/", $name, ".html")))
            .expect(concat!("parsing template ", $name))
    };
}

impl Templates {
    pub fn load() -> Self {
        let mut env = Environment::new();
        env.add_template("layout.html", include_str!("templates/layout.html")).expect("parsing layout.html");
        page!(env, "dashboard");
        page!(env, "events");
        page!(env, "device");
        page!(env, "register");
        page!(env, "settings_general");
        page!(env, "settings_controllers");
        page!(env, "settings_technitium");
        page!(env, "settings_zones");
        page!(env, "settings_identities");
        page!(env, "settings_networks");
        page!(env, "settings_network");
        page!(env, "settings_api_keys");
        Templates { env }
    }

    pub fn render(&self, name: &str, ctx: impl Serialize) -> Result<String, AppError> {
        let tmpl = self
            .env
            .get_template(name)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("template not found: {name}: {e}")))?;
        tmpl.render(ctx)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("rendering template {name}: {e:#}")))
    }
}
