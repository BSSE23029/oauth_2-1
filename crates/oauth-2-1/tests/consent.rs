use oauth_2_1::{
    evaluate_consent, ClientId, ConsentDecision, ConsentError, ConsentPolicy, ScopeSet,
};

struct FixedConsent {
    decision: ConsentDecision,
}

impl ConsentPolicy for FixedConsent {
    type Error = ();

    fn decide(
        &mut self,
        _client_id: ClientId,
        _requested: ScopeSet,
    ) -> Result<ConsentDecision, Self::Error> {
        Ok(self.decision)
    }
}

#[test]
fn consent_returns_only_the_policy_granted_subset() {
    let client = ClientId::new("device-ui").unwrap();
    let requested = ScopeSet::parse("read write admin").unwrap();
    let granted = ScopeSet::parse("read write").unwrap();
    let mut policy = FixedConsent {
        decision: ConsentDecision::Granted(granted),
    };

    assert_eq!(
        evaluate_consent(&mut policy, client, requested),
        Ok(granted)
    );
}

#[test]
fn consent_denial_and_scope_escalation_are_distinct() {
    let client = ClientId::new("device-ui").unwrap();
    let requested = ScopeSet::parse("read").unwrap();
    let mut denied = FixedConsent {
        decision: ConsentDecision::Denied,
    };
    assert_eq!(
        evaluate_consent(&mut denied, client, requested),
        Err(ConsentError::Denied)
    );

    let mut escalation = FixedConsent {
        decision: ConsentDecision::Granted(ScopeSet::parse("read admin").unwrap()),
    };
    assert_eq!(
        evaluate_consent(&mut escalation, client, requested),
        Err(ConsentError::ScopeEscalation)
    );
}
