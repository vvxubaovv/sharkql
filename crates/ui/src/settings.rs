use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sharkql_api::SettingsService;
use sharkql_kernel::{Context, Plugin, PluginMeta};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    pub template: String,
    pub base_url: String,
    pub model: String,
    /// Maximum model/tool rounds in one assistant turn.
    pub max_tool_rounds: u32,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            template: "deepseek".into(),
            base_url: "https://api.deepseek.com/v1".into(),
            model: "deepseek-chat".into(),
            max_tool_rounds: 64,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub language: String,
    pub theme: String,
    pub tshark_path: Option<String>,
    /// Directory for parsed DuckDB capture caches. None = default location.
    pub cache_dir: Option<String>,
    /// Loopback port for the MCP HTTP server.
    #[serde(default = "default_mcp_port")]
    pub mcp_port: u16,
    /// Empty keeps the original HH:mm:ss.SSSSSS frame time display.
    pub frame_time_format: String,
    /// Recently applied display filters, newest first.
    pub filter_history: Vec<String>,
    pub ai: AiConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: "zh-CN".into(),
            theme: "dark".into(),
            tshark_path: None,
            cache_dir: None,
            mcp_port: default_mcp_port(),
            frame_time_format: String::new(),
            filter_history: Vec::new(),
            ai: AiConfig::default(),
        }
    }
}

pub struct SettingsStore {
    path: PathBuf,
    config: Mutex<AppConfig>,
}

impl SettingsStore {
    pub fn load() -> Arc<Self> {
        let path = config_dir().join("config.toml");
        let config = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| toml::from_str::<AppConfig>(&text).ok())
            .unwrap_or_default();
        Arc::new(Self {
            path,
            config: Mutex::new(config),
        })
    }

    pub fn config(&self) -> AppConfig {
        self.config.lock().clone()
    }

    fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(&*self.config.lock())?;
        let tmp = self.path.with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        if self.path.exists() {
            let _ = std::fs::remove_file(&self.path);
        }
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("write {}", self.path.display()))?;
        Ok(())
    }

    pub fn set_language(&self, language: &str) -> Result<()> {
        self.config.lock().language = language.to_string();
        self.save()
    }

    pub fn set_theme(&self, theme: &str) -> Result<()> {
        self.config.lock().theme = theme.to_string();
        self.save()
    }

    pub fn set_tshark_path(&self, path: Option<String>) -> Result<()> {
        self.config.lock().tshark_path = path;
        self.save()
    }

    pub fn set_cache_dir(&self, path: Option<String>) -> Result<()> {
        self.config.lock().cache_dir = path
            .map(|path| path.trim().to_string())
            .filter(|path| !path.is_empty());
        self.save()
    }

    pub fn set_mcp_port(&self, port: u16) -> Result<()> {
        if port == 0 {
            return Err(anyhow::anyhow!("MCP port must be between 1 and 65535"));
        }
        self.config.lock().mcp_port = port;
        self.save()
    }

    pub fn set_frame_time_format(&self, format: &str) -> Result<()> {
        let format = format.trim();
        if format.chars().count() > 128 {
            return Err(anyhow::anyhow!(
                "frame time format must be at most 128 characters"
            ));
        }
        self.config.lock().frame_time_format = format.to_string();
        self.save()
    }

    pub fn filter_history(&self) -> Vec<String> {
        self.config.lock().filter_history.clone()
    }

    pub fn set_filter_history(&self, history: Vec<String>) -> Result<()> {
        {
            let mut config = self.config.lock();
            config.filter_history = history
                .into_iter()
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .take(12)
                .collect();
        }
        self.save()
    }

    pub fn set_ai(
        &self,
        template: &str,
        base_url: &str,
        model: &str,
        max_tool_rounds: u32,
    ) -> Result<()> {
        {
            let mut config = self.config.lock();
            config.ai.template = template.to_string();
            config.ai.base_url = base_url.to_string();
            config.ai.model = model.to_string();
            config.ai.max_tool_rounds = max_tool_rounds.clamp(1, 256);
        }
        self.save()
    }

    pub fn save_api_key(&self, provider: &str, key: &str) -> Result<()> {
        if key.trim().is_empty() {
            return Ok(());
        }
        let entry = keyring::Entry::new("SharkQL", &format!("ai:{provider}"))?;
        entry.set_password(key)?;
        Ok(())
    }

    pub fn load_api_key(&self, provider: &str) -> Option<String> {
        keyring::Entry::new("SharkQL", &format!("ai:{provider}"))
            .ok()
            .and_then(|entry| entry.get_password().ok())
    }
}

impl SettingsService for SettingsStore {
    fn language(&self) -> String {
        self.config.lock().language.clone()
    }

    fn theme(&self) -> String {
        self.config.lock().theme.clone()
    }

    fn tshark_path(&self) -> Option<String> {
        self.config.lock().tshark_path.clone()
    }

    fn cache_dir(&self) -> Option<String> {
        self.config.lock().cache_dir.clone()
    }

    fn mcp_port(&self) -> u16 {
        let port = self.config.lock().mcp_port;
        if port == 0 {
            default_mcp_port()
        } else {
            port
        }
    }

    fn ai_template(&self) -> String {
        self.config.lock().ai.template.clone()
    }

    fn ai_base_url(&self) -> String {
        self.config.lock().ai.base_url.clone()
    }

    fn ai_model(&self) -> String {
        self.config.lock().ai.model.clone()
    }
}

fn default_mcp_port() -> u16 {
    8787
}

fn config_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("SharkQL")
}

pub struct SettingsPlugin;

impl Plugin for SettingsPlugin {
    fn meta(&self) -> PluginMeta {
        PluginMeta::new("settings", "Settings").description("TOML settings, AI provider templates")
    }

    fn apply(&self, ctx: Context, _config: serde_json::Value) -> Result<()> {
        let store = SettingsStore::load();
        ctx.provide("settings.store", store.clone())?;
        ctx.provide(
            sharkql_api::services::SETTINGS,
            sharkql_api::Settings(store),
        )?;
        Ok(())
    }
}
