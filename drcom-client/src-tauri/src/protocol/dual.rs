use super::drcom0x::Drcom0xSession;
use super::eportal::EportalSession;
use super::{AuthMode, AuthProvider, BoxFuture, LoginCredentials, LoginSessionInfo, ProtocolError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveBackend {
    Wired,
    Wireless,
}

pub struct DualModeProvider {
    wired: Drcom0xSession,
    wireless: EportalSession,
    active: Option<ActiveBackend>,
}

impl Default for DualModeProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl DualModeProvider {
    pub fn new() -> Self {
        Self {
            wired: Drcom0xSession::new(),
            wireless: EportalSession::new(),
            active: None,
        }
    }

    fn pick_backend(creds: &LoginCredentials) -> ActiveBackend {
        match creds.auth_mode {
            AuthMode::Wired => ActiveBackend::Wired,
            AuthMode::Wireless => ActiveBackend::Wireless,
        }
    }
}

impl AuthProvider for DualModeProvider {
    fn name(&self) -> &'static str {
        match self.active {
            Some(ActiveBackend::Wireless) => self.wireless.name(),
            _ => self.wired.name(),
        }
    }

    fn login<'a>(
        &'a mut self,
        creds: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<LoginSessionInfo, ProtocolError>> {
        Box::pin(async move {
            let target = Self::pick_backend(creds);
            if let Some(prev) = self.active {
                if prev != target {
                    let _ = match prev {
                        ActiveBackend::Wired => self.wired.logout().await,
                        ActiveBackend::Wireless => self.wireless.logout().await,
                    };
                }
            }
            self.active = Some(target);
            match target {
                ActiveBackend::Wired => self.wired.login(creds).await,
                ActiveBackend::Wireless => self.wireless.login(creds).await,
            }
        })
    }

    fn keepalive_tick<'a>(&'a mut self) -> BoxFuture<'a, Result<(), ProtocolError>> {
        Box::pin(async move {
            match self.active {
                Some(ActiveBackend::Wired) => self.wired.keepalive_tick().await,
                Some(ActiveBackend::Wireless) => self.wireless.keepalive_tick().await,
                None => Err(ProtocolError::NotLoggedIn),
            }
        })
    }

    fn logout<'a>(&'a mut self) -> BoxFuture<'a, Result<(), ProtocolError>> {
        Box::pin(async move {
            let res = match self.active {
                Some(ActiveBackend::Wired) => self.wired.logout().await,
                Some(ActiveBackend::Wireless) => self.wireless.logout().await,
                None => Ok(()),
            };
            self.active = None;
            res
        })
    }

    fn release_local(&mut self) {
        self.wired.release_local();
        self.active = None;
    }
}
