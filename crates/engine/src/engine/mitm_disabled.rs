use std::sync::Arc;

use arc_swap::ArcSwapOption;
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::{ConnTable, Tunnel};

pub(crate) struct ResolvedLimits;
pub(crate) struct ActiveTerm(Arc<HomeDir>);
pub(crate) struct PreparedApply(bool);
pub(crate) struct PostCommitWork;

/// Stands in for the MITM engine in a build without the `mitm` feature: the engine's own
/// calls into it do nothing but hold the home. `concord-api` needs the feature for the MITM
/// methods.
pub struct MitmService {
    home: ArcSwapOption<HomeDir>,
}

impl ActiveTerm {
    pub(crate) fn home(&self) -> &Arc<HomeDir> {
        &self.0
    }
}

impl MitmService {
    pub(crate) const ENABLED: bool = false;

    pub(crate) fn new(
        _table: Arc<ConnTable>,
        _fetcher: Arc<dyn concord_group::Fetcher>,
        _events: super::events::OrderedEvents,
        _android: bool,
    ) -> Self {
        MitmService {
            home: ArcSwapOption::empty(),
        }
    }

    pub(crate) fn current_home(&self) -> Option<Arc<HomeDir>> {
        self.home.load_full()
    }

    pub(crate) fn snapshot_active(&self) -> Result<ActiveTerm, crate::error::Failure> {
        self.current_home()
            .map(ActiveTerm)
            .ok_or_else(|| crate::error::Failure::core(super::NOT_INITIALIZED))
    }

    pub(crate) fn script_hooks(
        &self,
    ) -> Option<std::sync::Arc<dyn concord_common::scripts::ScriptHooks>> {
        None
    }

    pub(crate) async fn start(
        &self,
        home: &Arc<HomeDir>,
        _tunnel: &Tunnel,
        _tasks: concord_common::Tasks,
        _pressure: &crate::oom::PressureArbiter,
    ) -> Result<(), crate::error::Failure> {
        self.home.store(Some(home.clone()));
        Ok(())
    }

    pub(crate) fn resolve_limits(
        &self,
        _section: &concord_config::MitmDef,
    ) -> Result<ResolvedLimits, crate::error::Failure> {
        Ok(ResolvedLimits)
    }

    pub(crate) fn default_limits(&self) -> ResolvedLimits {
        ResolvedLimits
    }

    pub(crate) async fn prepare_apply(
        &self,
        _term: ActiveTerm,
        section: &concord_config::MitmDef,
        _modules: Vec<concord_config::mitm::modules::AppliedModule>,
        _limits: ResolvedLimits,
        _trust: Arc<TrustStore>,
        _tasks: concord_common::Tasks,
    ) -> Result<PreparedApply, crate::error::Failure> {
        Ok(PreparedApply(section.enable))
    }

    pub(crate) fn commit_apply_locked(
        &self,
        prepared: PreparedApply,
        _trusted_ca: Option<String>,
    ) -> PostCommitWork {
        if prepared.0 {
            tracing::warn!("[MITM] this build has no MITM; the section is ignored");
        }
        PostCommitWork
    }

    pub(crate) async fn finish_post_commit(&self, _work: PostCommitWork) {}

    pub(crate) fn set_running(&self, _running: bool) {}

    pub(crate) fn apply_effective_pressure(&self, _level: u8) {}

    pub(crate) fn set_capture(&self, _on: bool) {}

    pub(crate) fn set_trusted_ca(&self, _fingerprint: Option<String>) {}

    pub(crate) fn network_changed(&self) {}

    pub(crate) async fn shutdown(&self) {
        self.home.store(None);
    }
}
