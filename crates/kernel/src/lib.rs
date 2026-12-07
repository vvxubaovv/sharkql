//! A small Cordis-style plugin kernel for SharkQL.
//!
//! The kernel is deliberately single-threaded (`Rc`/`RefCell`): all plugin
//! state lives on the UI thread. Long-running work is handed to worker threads
//! that communicate through `Send` messages.
//!
//! Core semantics:
//! - a plugin declares the services it needs (`inject`);
//! - it starts automatically when all of them exist;
//! - every resource it creates is registered as an `effect` (LIFO cleanup);
//! - typed events decouple producers and consumers;
//! - a failed plugin is isolated and its services are withdrawn.

use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

use anyhow::{anyhow, Result};
use serde_json::Value as Config;

pub type ServiceKey = &'static str;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PluginId(pub u64);

#[derive(Clone, Debug)]
pub struct PluginMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub version: &'static str,
    pub description: &'static str,
}

impl PluginMeta {
    pub const fn new(id: &'static str, name: &'static str) -> Self {
        Self {
            id,
            name,
            version: env!("CARGO_PKG_VERSION"),
            description: "",
        }
    }

    pub const fn description(mut self, description: &'static str) -> Self {
        self.description = description;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginState {
    Pending,
    Loading,
    Active,
    Failed,
    Disposed,
}

pub trait Plugin: 'static {
    fn meta(&self) -> PluginMeta;

    /// Services that must exist before `apply` is called.
    fn inject(&self) -> &'static [ServiceKey] {
        &[]
    }

    /// Called on the UI thread. Register every resource as an effect.
    fn apply(&self, ctx: Context, config: Config) -> Result<()>;
}

#[derive(Clone)]
struct ServiceSlot {
    value: Rc<dyn Any>,
    owner: Option<PluginId>,
}

struct Effect {
    owner: Option<PluginId>,
    label: String,
    dispose: Option<Box<dyn FnOnce()>>,
}

impl Effect {
    fn run(mut self) {
        if let Some(dispose) = self.dispose.take() {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(dispose)) {
                let msg = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("unknown panic");
                log::error!("effect `{}` panicked during cleanup: {msg}", self.label);
            }
        }
    }
}

struct PluginEntry {
    id: PluginId,
    plugin: Rc<dyn Plugin>,
    config: Config,
    state: PluginState,
    error: Option<String>,
}

struct KernelInner {
    services: RefCell<HashMap<ServiceKey, ServiceSlot>>,
    effects: RefCell<Vec<Effect>>,
    plugins: RefCell<Vec<PluginEntry>>,
    next_plugin: RefCell<u64>,
    starting: RefCell<bool>,
    subscriptions: RefCell<HashMap<TypeId, Vec<(u64, Rc<dyn Fn(&dyn Any)>)>>>,
    next_subscription: RefCell<u64>,
    shutting_down: RefCell<bool>,
    diagnostics: RefCell<Vec<String>>,
}

impl KernelInner {
    fn new() -> Self {
        Self {
            services: RefCell::new(HashMap::new()),
            effects: RefCell::new(Vec::new()),
            plugins: RefCell::new(Vec::new()),
            next_plugin: RefCell::new(0),
            starting: RefCell::new(false),
            subscriptions: RefCell::new(HashMap::new()),
            next_subscription: RefCell::new(0),
            shutting_down: RefCell::new(false),
            diagnostics: RefCell::new(Vec::new()),
        }
    }

    fn push_effect(
        &self,
        owner: Option<PluginId>,
        label: String,
        dispose: impl FnOnce() + 'static,
    ) {
        if *self.shutting_down.borrow() {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(dispose)) {
                log::error!("effect `{label}` failed after shutdown: {payload:?}");
            }
            return;
        }
        self.effects.borrow_mut().push(Effect {
            owner,
            label,
            dispose: Some(Box::new(dispose)),
        });
    }

    fn run_effects_of(&self, owner: PluginId) {
        let mut kept = Vec::new();
        let effects = std::mem::take(&mut *self.effects.borrow_mut());
        for effect in effects.into_iter().rev() {
            if effect.owner == Some(owner) {
                effect.run();
            } else {
                kept.push(effect);
            }
        }
        kept.reverse();
        *self.effects.borrow_mut() = kept;
    }

    fn withdraw_services_of(&self, owner: PluginId) {
        self.services
            .borrow_mut()
            .retain(|_, slot| slot.owner != Some(owner));
    }
}

#[derive(Clone)]
pub struct Context {
    inner: Rc<KernelInner>,
    owner: Option<PluginId>,
}

impl Context {
    fn new(inner: Rc<KernelInner>, owner: Option<PluginId>) -> Self {
        Self { inner, owner }
    }

    pub fn owner(&self) -> Option<PluginId> {
        self.owner
    }

    pub fn provide<T: 'static>(&self, key: ServiceKey, value: T) -> Result<()> {
        self.provide_rc(key, Rc::new(value))
    }

    pub fn provide_rc<T: 'static>(&self, key: ServiceKey, value: Rc<T>) -> Result<()> {
        {
            let mut services = self.inner.services.borrow_mut();
            if services.contains_key(key) {
                return Err(anyhow!("service `{key}` is already provided"));
            }
            services.insert(
                key,
                ServiceSlot {
                    value: value as Rc<dyn Any>,
                    owner: self.owner,
                },
            );
        }
        self.start_pending();
        Ok(())
    }

    pub fn service<T: 'static>(&self, key: ServiceKey) -> Option<Rc<T>> {
        let value = self.inner.services.borrow().get(key)?.value.clone();
        value.downcast::<T>().ok()
    }

    pub fn require<T: 'static>(&self, key: ServiceKey) -> Result<Rc<T>> {
        self.service(key)
            .ok_or_else(|| anyhow!("missing service `{key}`"))
    }

    pub fn has_service(&self, key: ServiceKey) -> bool {
        self.inner.services.borrow().contains_key(key)
    }

    /// Register a cleanup action owned by this context. Effects run LIFO.
    pub fn effect(&self, label: impl Into<String>, dispose: impl FnOnce() + 'static) {
        self.inner.push_effect(self.owner, label.into(), dispose);
    }

    pub fn on<E: Clone + 'static>(&self, handler: impl Fn(&E) + 'static) {
        let type_id = TypeId::of::<E>();
        let id = {
            let mut next = self.inner.next_subscription.borrow_mut();
            *next += 1;
            *next
        };
        let handler: Rc<dyn Fn(&dyn Any)> = Rc::new(move |event: &dyn Any| {
            if let Some(event) = event.downcast_ref::<E>() {
                handler(event);
            }
        });
        self.inner
            .subscriptions
            .borrow_mut()
            .entry(type_id)
            .or_default()
            .push((id, handler));
        let inner = self.inner.clone();
        self.effect("event subscription", move || {
            if let Some(list) = inner.subscriptions.borrow_mut().get_mut(&type_id) {
                list.retain(|(sid, _)| *sid != id);
            }
        });
    }

    pub fn emit<E: Clone + 'static>(&self, event: &E) {
        let listeners = self
            .inner
            .subscriptions
            .borrow()
            .get(&TypeId::of::<E>())
            .cloned()
            .unwrap_or_default();
        for (_, listener) in listeners {
            listener(event);
        }
    }

    pub fn plugin<P: Plugin + 'static>(&self, plugin: P) -> PluginId {
        self.plugin_with(plugin, Config::Null)
    }

    pub fn plugin_with<P: Plugin + 'static>(
        &self,
        plugin: P,
        config: impl Into<Config>,
    ) -> PluginId {
        let id = {
            let mut next = self.inner.next_plugin.borrow_mut();
            *next += 1;
            PluginId(*next)
        };
        self.inner.plugins.borrow_mut().push(PluginEntry {
            id,
            plugin: Rc::new(plugin),
            config: config.into(),
            state: PluginState::Pending,
            error: None,
        });
        self.start_pending();
        id
    }

    pub fn diagnostics(&self) -> Vec<String> {
        self.inner.diagnostics.borrow().clone()
    }

    pub fn start_pending(&self) {
        let inner = self.inner.clone();
        if *inner.starting.borrow() {
            return;
        }
        *inner.starting.borrow_mut() = true;

        loop {
            let candidate = {
                let services = inner.services.borrow();
                let plugins = inner.plugins.borrow();
                plugins
                    .iter()
                    .find(|entry| {
                        entry.state == PluginState::Pending
                            && entry
                                .plugin
                                .inject()
                                .iter()
                                .all(|key| services.contains_key(key))
                    })
                    .map(|entry| (entry.id, entry.plugin.clone(), entry.config.clone()))
            };

            let Some((id, plugin, config)) = candidate else {
                break;
            };

            {
                let mut plugins = inner.plugins.borrow_mut();
                if let Some(entry) = plugins.iter_mut().find(|entry| entry.id == id) {
                    entry.state = PluginState::Loading;
                }
            }

            let ctx = Context::new(inner.clone(), Some(id));
            let result = catch_unwind(AssertUnwindSafe(|| plugin.apply(ctx, config)));

            let mut plugins = inner.plugins.borrow_mut();
            let Some(entry) = plugins.iter_mut().find(|entry| entry.id == id) else {
                continue;
            };

            match result {
                Ok(Ok(())) => {
                    entry.state = PluginState::Active;
                }
                Ok(Err(error)) => {
                    entry.state = PluginState::Failed;
                    entry.error = Some(error.to_string());
                    log::error!("plugin `{}` failed: {error}", plugin.meta().id);
                }
                Err(payload) => {
                    let msg = payload
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("unknown panic");
                    entry.state = PluginState::Failed;
                    entry.error = Some(msg.to_string());
                    log::error!("plugin `{}` panicked: {msg}", plugin.meta().id);
                }
            }

            if entry.state == PluginState::Failed {
                let error = entry.error.clone().unwrap_or_default();
                drop(plugins);
                inner.run_effects_of(id);
                inner.withdraw_services_of(id);
                inner
                    .diagnostics
                    .borrow_mut()
                    .push(format!("{}: {error}", plugin.meta().id));
            }
        }

        *inner.starting.borrow_mut() = false;
    }
}

pub struct Kernel {
    inner: Rc<KernelInner>,
}

impl Kernel {
    pub fn new() -> Self {
        Self {
            inner: Rc::new(KernelInner::new()),
        }
    }

    pub fn context(&self) -> Context {
        Context::new(self.inner.clone(), None)
    }

    /// Explicit boot checkpoint; `ctx.plugin` already tries to start plugins.
    pub fn start(&self) -> Result<()> {
        self.context().start_pending();
        Ok(())
    }

    pub fn shutdown(&self) {
        *self.inner.shutting_down.borrow_mut() = true;
        let effects = std::mem::take(&mut *self.inner.effects.borrow_mut());
        for effect in effects.into_iter().rev() {
            effect.run();
        }
        self.inner.services.borrow_mut().clear();
    }

    pub fn diagnostics(&self) -> Vec<String> {
        self.inner.diagnostics.borrow().clone()
    }
}

impl Default for Kernel {
    fn default() -> Self {
        Self::new()
    }
}
