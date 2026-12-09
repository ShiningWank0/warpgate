use std::collections::{HashMap, HashSet};

use super::CredentialKind;
use super::entry_point_policy::{DisabledEntryPoints, EntryPoint, gate};
use super::mfa_policy::{MfaDecision, mfa_decision, missing_mfa_factors};
use crate::Protocol;

pub enum CredentialPolicyResponse {
    Ok,
    Need(HashSet<CredentialKind>),
    /// The policy can never be satisfied with the credentials this user and
    /// protocol support. The login is refused.
    Refused,
}

pub trait CredentialPolicy {
    fn is_sufficient(
        &self,
        protocol: Protocol,
        valid_credentials: &HashSet<CredentialKind>,
    ) -> CredentialPolicyResponse;
}

pub struct AnySingleCredentialPolicy {
    pub supported_credential_types: HashSet<CredentialKind>,
}

pub struct AllCredentialsPolicy {
    pub required_credential_types: HashSet<CredentialKind>,
    pub supported_credential_types: HashSet<CredentialKind>,
}

/// The whole login policy of an agent account: a registered SSH public key
/// on the SSH listener, alone. No second factor is asked for, and nothing
/// else is accepted anywhere: every other protocol is refused.
pub struct AgentKeyPolicy;

impl CredentialPolicy for AgentKeyPolicy {
    fn is_sufficient(
        &self,
        protocol: Protocol,
        valid_credentials: &HashSet<CredentialKind>,
    ) -> CredentialPolicyResponse {
        if protocol != Protocol::Ssh {
            CredentialPolicyResponse::Refused
        } else if valid_credentials.contains(&CredentialKind::PublicKey) {
            CredentialPolicyResponse::Ok
        } else {
            CredentialPolicyResponse::Need(HashSet::from([CredentialKind::PublicKey]))
        }
    }
}

pub struct PerProtocolCredentialPolicy {
    pub protocols: HashMap<Protocol, Box<dyn CredentialPolicy + Send + Sync>>,
    pub default: Box<dyn CredentialPolicy + Send + Sync>,
}

/// The outermost policy of a user who has entry points disabled: there, the
/// login is refused whatever the credentials; elsewhere `inner` decides.
pub struct EntryPointPolicy {
    pub disabled: DisabledEntryPoints,
    pub inner: Box<dyn CredentialPolicy + Send + Sync>,
}

/// The entry point a protocol is.
pub const fn entry_point(protocol: Protocol) -> EntryPoint {
    match protocol {
        Protocol::Http => EntryPoint::Http,
        Protocol::Ssh => EntryPoint::Ssh,
        Protocol::MySql => EntryPoint::MySql,
        Protocol::Postgres => EntryPoint::Postgres,
        Protocol::Kubernetes => EntryPoint::Kubernetes,
        Protocol::Vnc => EntryPoint::Vnc,
        Protocol::Rdp => EntryPoint::Rdp,
    }
}

impl CredentialPolicy for EntryPointPolicy {
    fn is_sufficient(
        &self,
        protocol: Protocol,
        valid_credentials: &HashSet<CredentialKind>,
    ) -> CredentialPolicyResponse {
        gate(
            self.disabled,
            entry_point(protocol),
            || self.inner.is_sufficient(protocol, valid_credentials),
            CredentialPolicyResponse::Refused,
        )
    }
}

/// Wrapper policy that slaps a `required` MFA factor on top of another one
pub struct MfaEnforcementPolicy {
    pub inner: Box<dyn CredentialPolicy + Send + Sync>,
    pub required: HashMap<Protocol, CredentialKind>,
    pub supported_credential_types: HashSet<CredentialKind>,
}

impl CredentialPolicy for AnySingleCredentialPolicy {
    fn is_sufficient(
        &self,
        _protocol: Protocol,
        valid_credentials: &HashSet<CredentialKind>,
    ) -> CredentialPolicyResponse {
        // Never treat OTP alone as sufficient
        let sufficient = valid_credentials
            .iter()
            .any(|kind| *kind != CredentialKind::Totp);
        if sufficient {
            CredentialPolicyResponse::Ok
        } else {
            CredentialPolicyResponse::Need(
                self.supported_credential_types
                    .difference(valid_credentials)
                    .copied()
                    .collect(),
            )
        }
    }
}

impl CredentialPolicy for AllCredentialsPolicy {
    fn is_sufficient(
        &self,
        _protocol: Protocol,
        valid_credentials: &HashSet<CredentialKind>,
    ) -> CredentialPolicyResponse {
        if !valid_credentials.is_empty()
            && valid_credentials.is_superset(&self.required_credential_types)
        {
            CredentialPolicyResponse::Ok
        } else {
            CredentialPolicyResponse::Need(
                self.required_credential_types
                    .difference(valid_credentials)
                    .copied()
                    .collect(),
            )
        }
    }
}

impl CredentialPolicy for PerProtocolCredentialPolicy {
    fn is_sufficient(
        &self,
        protocol: Protocol,
        valid_credentials: &HashSet<CredentialKind>,
    ) -> CredentialPolicyResponse {
        // A protocol without a configured override intentionally falls back to
        // the default policy.
        self.protocols
            .get(&protocol)
            .unwrap_or(&self.default)
            .is_sufficient(protocol, valid_credentials)
    }
}

impl CredentialPolicy for MfaEnforcementPolicy {
    fn is_sufficient(
        &self,
        protocol: Protocol,
        valid_credentials: &HashSet<CredentialKind>,
    ) -> CredentialPolicyResponse {
        let response = self.inner.is_sufficient(protocol, valid_credentials);
        let Some(&factor_kind) = self.required.get(&protocol) else {
            return response;
        };
        let missing = missing_mfa_factors(
            valid_credentials.contains(&factor_kind),
            factor_kind == CredentialKind::Totp,
            valid_credentials
                .iter()
                .any(|kind| *kind != CredentialKind::Totp),
        );
        let inner_offers_separate = match &response {
            CredentialPolicyResponse::Ok => false,
            CredentialPolicyResponse::Need(needed) => {
                needed.iter().any(|kind| *kind != CredentialKind::Totp)
            }
            CredentialPolicyResponse::Refused => return CredentialPolicyResponse::Refused,
        };
        // The account policy can explicitly require only OTP. With global
        // MFA enabled, offer a separate factor the protocol and user support.
        let separate_factors = self
            .supported_credential_types
            .iter()
            .copied()
            .filter(|kind| *kind != CredentialKind::Totp);
        match mfa_decision(
            missing,
            inner_offers_separate,
            separate_factors.clone().next().is_some(),
        ) {
            MfaDecision::Inner => response,
            MfaDecision::Need { factor, separate } => {
                let mut needed = match response {
                    CredentialPolicyResponse::Need(needed) => needed,
                    CredentialPolicyResponse::Ok | CredentialPolicyResponse::Refused => {
                        HashSet::new()
                    }
                };
                if factor {
                    needed.insert(factor_kind);
                }
                if separate {
                    needed.extend(separate_factors);
                }
                CredentialPolicyResponse::Need(needed)
            }
            MfaDecision::Refuse => CredentialPolicyResponse::Refused,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrapper(
        inner: Box<dyn CredentialPolicy + Send + Sync>,
        required: &[(Protocol, CredentialKind)],
    ) -> MfaEnforcementPolicy {
        MfaEnforcementPolicy {
            inner,
            required: required.iter().copied().collect(),
            supported_credential_types: kinds(&[CredentialKind::Password, CredentialKind::Totp]),
        }
    }

    fn permissive_inner() -> Box<dyn CredentialPolicy + Send + Sync> {
        Box::new(AnySingleCredentialPolicy {
            supported_credential_types: [CredentialKind::Password].into_iter().collect(),
        })
    }

    fn kinds(kinds: &[CredentialKind]) -> HashSet<CredentialKind> {
        kinds.iter().copied().collect()
    }

    #[test]
    fn mfa_policy_passes_through_unlisted_protocols() {
        let policy = wrapper(permissive_inner(), &[(Protocol::Ssh, CredentialKind::Totp)]);
        assert!(matches!(
            policy.is_sufficient(Protocol::Http, &kinds(&[CredentialKind::Password])),
            CredentialPolicyResponse::Ok
        ));
    }

    #[test]
    fn mfa_policy_demands_missing_factor() {
        let policy = wrapper(permissive_inner(), &[(Protocol::Ssh, CredentialKind::Totp)]);
        let CredentialPolicyResponse::Need(needed) =
            policy.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::Password]))
        else {
            panic!("expected Need");
        };
        assert_eq!(needed, [CredentialKind::Totp].into_iter().collect());
    }

    #[test]
    fn mfa_policy_accepts_presented_factor() {
        let policy = wrapper(permissive_inner(), &[(Protocol::Ssh, CredentialKind::Totp)]);
        assert!(matches!(
            policy.is_sufficient(
                Protocol::Ssh,
                &kinds(&[CredentialKind::Password, CredentialKind::Totp])
            ),
            CredentialPolicyResponse::Ok
        ));
    }

    fn any_single(supported: &[CredentialKind]) -> AnySingleCredentialPolicy {
        AnySingleCredentialPolicy {
            supported_credential_types: kinds(supported),
        }
    }

    #[test]
    fn any_single_rejects_lone_otp_when_user_has_first_factor() {
        let policy = any_single(&[CredentialKind::Password, CredentialKind::Totp]);
        let CredentialPolicyResponse::Need(needed) =
            policy.is_sufficient(Protocol::Http, &kinds(&[CredentialKind::Totp]))
        else {
            panic!("expected Need");
        };
        assert_eq!(needed, kinds(&[CredentialKind::Password]));
        assert!(matches!(
            policy.is_sufficient(
                Protocol::Http,
                &kinds(&[CredentialKind::Password, CredentialKind::Totp])
            ),
            CredentialPolicyResponse::Ok
        ));
        assert!(matches!(
            policy.is_sufficient(Protocol::Http, &kinds(&[CredentialKind::Password])),
            CredentialPolicyResponse::Ok
        ));
    }

    #[test]
    fn any_single_never_accepts_lone_otp() {
        let policy = any_single(&[CredentialKind::Totp]);
        assert!(matches!(
            policy.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::Totp])),
            CredentialPolicyResponse::Need(_)
        ));
    }

    #[test]
    fn mfa_require_does_not_accept_lone_otp() {
        let policy = wrapper(
            Box::new(any_single(&[
                CredentialKind::Password,
                CredentialKind::PublicKey,
                CredentialKind::Totp,
            ])),
            &[(Protocol::Ssh, CredentialKind::Totp)],
        );
        let CredentialPolicyResponse::Need(needed) =
            policy.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::Totp]))
        else {
            panic!("expected Need");
        };
        assert_eq!(
            needed,
            kinds(&[CredentialKind::Password, CredentialKind::PublicKey])
        );
    }

    #[test]
    fn security_invariant_mfa_requires_primary_with_otp_only_account_policy() {
        let inner = Box::new(AllCredentialsPolicy {
            required_credential_types: kinds(&[CredentialKind::Totp]),
            supported_credential_types: kinds(&[CredentialKind::Password, CredentialKind::Totp]),
        });
        let policy = wrapper(inner, &[(Protocol::Ssh, CredentialKind::Totp)]);
        let CredentialPolicyResponse::Need(needed) =
            policy.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::Totp]))
        else {
            panic!("expected a separate credential");
        };
        assert_eq!(needed, kinds(&[CredentialKind::Password]));

        assert!(matches!(
            policy.is_sufficient(
                Protocol::Ssh,
                &kinds(&[CredentialKind::Password, CredentialKind::Totp]),
            ),
            CredentialPolicyResponse::Ok
        ));
    }

    #[test]
    fn security_invariant_mfa_accepts_verified_browser_approval() {
        let policy = wrapper(
            permissive_inner(),
            &[(Protocol::Postgres, CredentialKind::WebUserApproval)],
        );
        assert!(matches!(
            policy.is_sufficient(
                Protocol::Postgres,
                &kinds(&[CredentialKind::WebUserApproval])
            ),
            CredentialPolicyResponse::Ok
        ));
    }

    #[test]
    fn mfa_policy_merges_with_inner_needs() {
        let inner = Box::new(AllCredentialsPolicy {
            required_credential_types: [CredentialKind::Password].into_iter().collect(),
            supported_credential_types: [CredentialKind::Password].into_iter().collect(),
        });
        let policy = wrapper(inner, &[(Protocol::Ssh, CredentialKind::Totp)]);
        let CredentialPolicyResponse::Need(needed) =
            policy.is_sufficient(Protocol::Ssh, &kinds(&[]))
        else {
            panic!("expected Need");
        };
        assert_eq!(
            needed,
            [CredentialKind::Password, CredentialKind::Totp]
                .into_iter()
                .collect()
        );
    }

    /// The account policy asks only for TOTP and the user has nothing else.
    fn totp_only_account(supported: &[CredentialKind]) -> MfaEnforcementPolicy {
        MfaEnforcementPolicy {
            inner: Box::new(AllCredentialsPolicy {
                required_credential_types: kinds(&[CredentialKind::Totp]),
                supported_credential_types: kinds(supported),
            }),
            required: [(Protocol::Ssh, CredentialKind::Totp)]
                .into_iter()
                .collect(),
            supported_credential_types: kinds(supported),
        }
    }

    #[test]
    fn security_invariant_mfa_refuses_when_no_separate_factor_can_be_offered() {
        let policy = totp_only_account(&[CredentialKind::Totp]);
        for valid in [kinds(&[]), kinds(&[CredentialKind::Totp])] {
            assert!(
                matches!(
                    policy.is_sufficient(Protocol::Ssh, &valid),
                    CredentialPolicyResponse::Refused
                ),
                "with {valid:?}"
            );
        }
    }

    #[test]
    fn security_invariant_mfa_asks_totp_only_users_for_another_factor_they_have() {
        // The browser approval is the only other factor this user has
        let policy = totp_only_account(&[CredentialKind::Totp, CredentialKind::WebUserApproval]);
        let CredentialPolicyResponse::Need(needed) =
            policy.is_sufficient(Protocol::Ssh, &kinds(&[CredentialKind::Totp]))
        else {
            panic!("expected the browser approval to be asked for");
        };
        assert_eq!(needed, kinds(&[CredentialKind::WebUserApproval]));
        assert!(matches!(
            policy.is_sufficient(
                Protocol::Ssh,
                &kinds(&[CredentialKind::Totp, CredentialKind::WebUserApproval])
            ),
            CredentialPolicyResponse::Ok
        ));
    }

    #[test]
    fn security_invariant_mfa_never_answers_need_with_nothing_to_give() {
        let all = [
            CredentialKind::Password,
            CredentialKind::PublicKey,
            CredentialKind::Totp,
            CredentialKind::Sso,
            CredentialKind::WebUserApproval,
        ];
        // Every subset of supported factors, valid factors and account
        // policy requirements, with TOTP as the MFA factor
        let subsets = |mask: u32| -> HashSet<CredentialKind> {
            all.iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, kind)| *kind)
                .collect()
        };
        for supported in 0..32 {
            for required in 0..32 {
                for valid in 0..32 {
                    let policy = MfaEnforcementPolicy {
                        inner: Box::new(AllCredentialsPolicy {
                            required_credential_types: subsets(required),
                            supported_credential_types: subsets(supported),
                        }),
                        required: [(Protocol::Ssh, CredentialKind::Totp)]
                            .into_iter()
                            .collect(),
                        supported_credential_types: subsets(supported),
                    };
                    let valid = subsets(valid);
                    let separate = valid.iter().any(|kind| *kind != CredentialKind::Totp);
                    match policy.is_sufficient(Protocol::Ssh, &valid) {
                        CredentialPolicyResponse::Ok => {
                            assert!(valid.contains(&CredentialKind::Totp) && separate);
                        }
                        CredentialPolicyResponse::Need(needed) => {
                            assert!(!needed.is_empty(), "{supported} {required} {valid:?}");
                        }
                        CredentialPolicyResponse::Refused => {
                            assert!(!separate);
                            assert!(
                                !subsets(supported)
                                    .iter()
                                    .chain(subsets(required).iter())
                                    .any(|kind| *kind != CredentialKind::Totp
                                        && !valid.contains(kind))
                            );
                        }
                    }
                }
            }
        }
    }

    const ALL_KINDS: [CredentialKind; 6] = [
        CredentialKind::Password,
        CredentialKind::PublicKey,
        CredentialKind::Certificate,
        CredentialKind::Totp,
        CredentialKind::Sso,
        CredentialKind::WebUserApproval,
    ];

    /// Every set of credential kinds a login can have verified.
    fn every_credential_set() -> Vec<HashSet<CredentialKind>> {
        (0u32..1 << ALL_KINDS.len())
            .map(|bits| {
                ALL_KINDS
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| bits & (1 << i) != 0)
                    .map(|(_, kind)| *kind)
                    .collect()
            })
            .collect()
    }

    /// The policies a user can have under the gate: any credential, a
    /// required combination, and either of them under enforced MFA.
    fn inner_policies() -> Vec<Box<dyn CredentialPolicy + Send + Sync>> {
        let all = || kinds(&ALL_KINDS);
        let any = || -> Box<dyn CredentialPolicy + Send + Sync> {
            Box::new(AnySingleCredentialPolicy {
                supported_credential_types: all(),
            })
        };
        let required = || -> Box<dyn CredentialPolicy + Send + Sync> {
            Box::new(AllCredentialsPolicy {
                required_credential_types: kinds(&[CredentialKind::PublicKey]),
                supported_credential_types: all(),
            })
        };
        let mfa = |inner| -> Box<dyn CredentialPolicy + Send + Sync> {
            Box::new(MfaEnforcementPolicy {
                inner,
                required: Protocol::all()
                    .map(|protocol| (protocol, CredentialKind::Totp))
                    .collect(),
                supported_credential_types: all(),
            })
        };
        vec![any(), required(), mfa(any()), mfa(required())]
    }

    fn same(a: &CredentialPolicyResponse, b: &CredentialPolicyResponse) -> bool {
        match (a, b) {
            (CredentialPolicyResponse::Ok, CredentialPolicyResponse::Ok)
            | (CredentialPolicyResponse::Refused, CredentialPolicyResponse::Refused) => true,
            (CredentialPolicyResponse::Need(a), CredentialPolicyResponse::Need(b)) => a == b,
            _ => false,
        }
    }

    #[test]
    fn security_invariant_a_disabled_entry_point_refuses_every_credential_set() {
        for disabled in Protocol::all() {
            for inner in inner_policies() {
                let policy = EntryPointPolicy {
                    disabled: DisabledEntryPoints::NONE.with(entry_point(disabled)),
                    inner,
                };
                for credentials in every_credential_set() {
                    for protocol in Protocol::all() {
                        let answer = policy.is_sufficient(protocol, &credentials);
                        if protocol == disabled {
                            assert!(
                                matches!(answer, CredentialPolicyResponse::Refused),
                                "{protocol:?} with {credentials:?}"
                            );
                        } else {
                            let unchanged = policy.inner.is_sufficient(protocol, &credentials);
                            assert!(
                                same(&answer, &unchanged),
                                "{protocol:?} with {credentials:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// A disabled account is refused at every entry point with every set of
    /// credentials and every policy behind the gate, whatever its per-entry
    /// settings; enabled again, it is gated by those settings exactly.
    #[test]
    fn security_invariant_a_disabled_account_refuses_every_credential_set_everywhere() {
        let per_entry_settings = std::iter::once(DisabledEntryPoints::NONE).chain(
            Protocol::all().map(|protocol| DisabledEntryPoints::NONE.with(entry_point(protocol))),
        );
        for per_entry in per_entry_settings {
            assert_eq!(
                DisabledEntryPoints::for_account(false, per_entry),
                per_entry
            );
            for inner in inner_policies() {
                let policy = EntryPointPolicy {
                    disabled: DisabledEntryPoints::for_account(true, per_entry),
                    inner,
                };
                for credentials in every_credential_set() {
                    for protocol in Protocol::all() {
                        assert!(
                            matches!(
                                policy.is_sufficient(protocol, &credentials),
                                CredentialPolicyResponse::Refused
                            ),
                            "{protocol:?} with {credentials:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_protocol_is_its_own_entry_point() {
        for a in Protocol::all() {
            let disabled = DisabledEntryPoints::NONE.with(entry_point(a));
            for b in Protocol::all() {
                assert_eq!(disabled.contains(entry_point(b)), a == b, "{a:?} {b:?}");
            }
        }
    }
}
