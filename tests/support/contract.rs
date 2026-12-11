//! Pure Core preimages for the local retention pilot. Signature bytes and
//! executor declarations are synthetic; the daemon must never turn them into
//! authenticated Grid evidence or actual execution eligibility.
use super::*;
use loxi_core::*;
use sha2::{Digest as _, Sha256};

pub const WIRE: u16 = 4;
pub const C: Id = [15; 16];
pub const OWNER_C: Id = [16; 16];
pub const ALIAS_C: Id = [17; 16];
pub const DEFAULT_APPS: [(Id, u8); 3] = [(A, 0x3f), (B, 0x3f), (C, 2)];

fn d(n: u8) -> Digest {
    Digest([n; 32])
}
fn name(n: &str) -> Name {
    Name::new(n).unwrap()
}
fn q(n: &str) -> QualifiedId {
    QualifiedId {
        domain: name("compute"),
        name: name(n),
        version: 1,
    }
}
fn validity() -> Validity {
    Validity {
        issued_ms: 9000,
        expires_ms: 30000,
    }
}
pub fn owner(app: Id) -> Owner {
    Owner {
        authority: AuthorityId([41; 16]),
        kind: OwnerKind::Client,
        subject: OwnerId(if app == A {
            OWNER_A
        } else if app == B {
            OWNER_B
        } else {
            OWNER_C
        }),
    }
}
pub fn alias(app: Id) -> Id {
    if app == A {
        ALIAS_A
    } else if app == B {
        ALIAS_B
    } else {
        ALIAS_C
    }
}
fn app_for_alias(a: Id) -> Id {
    if a == ALIAS_A {
        A
    } else if a == ALIAS_B {
        B
    } else {
        C
    }
}
fn bounds() -> ResourceBounds {
    ResourceBounds {
        axes: List(vec![
            AxisBounds {
                kind: ResourceKind::Cpu,
                unit: Unit::Millicores,
                min: 500,
                max: 1000,
            },
            AxisBounds {
                kind: ResourceKind::Ram,
                unit: Unit::Bytes,
                min: 1 << 20,
                max: 1 << 21,
            },
        ]),
    }
}
fn guarantees() -> List<GuaranteeRef, 11> {
    List(
        vec![
            GuaranteeKind::CpuLimit,
            GuaranteeKind::MemoryLimit,
            GuaranteeKind::FsBoundary,
            GuaranteeKind::NetworkBoundary,
            GuaranteeKind::DescendantBoundary,
            GuaranteeKind::OriginalStop,
        ]
        .into_iter()
        .map(|kind| GuaranteeRef {
            kind,
            scheme: d(61),
        })
        .collect(),
    )
}
fn manifest() -> Manifest {
    Manifest {
        module: q("module"),
        operation: q("hash"),
        schema: q("profile"),
        main: ArtifactSpec {
            kind: ArtifactKind::Module,
            content: d(11),
            bytes: 1,
            descriptor: d(12),
            identity: q("module"),
            provenance: d(13),
        },
        entrypoint: name("run"),
        dependencies: List(vec![]),
        root_children: List(vec![]),
        runtime: RuntimeSpec {
            runtime: q("runtime"),
            binary: d(14),
            descriptor: d(15),
            platform: name("darwin"),
            arch: name("arm64"),
            abi: q("abi"),
            format: name("wasm"),
        },
        inputs: List(vec![]),
        parameters: None,
        output: SchemaSpec {
            schema: q("output"),
            definition: d(16),
            max_bytes: 32,
        },
        bounds: bounds(),
        permissions: List(vec![]),
        guarantees: guarantees(),
        verification_method: q("verify"),
        verification_descriptor: d(17),
    }
}
fn profile(m: &Manifest) -> ProfileIdentity {
    ProfileIdentity {
        schema: m.schema.clone(),
        artifact: m.main.content,
        descriptor: m.main.descriptor,
        capabilities: List(vec![q("hash")]),
        operation: m.operation.clone(),
        manifest_digest: digest(m).unwrap(),
        runtime: m.runtime.clone(),
        bounds: m.bounds.clone(),
        permissions: m.permissions.clone(),
        guarantees: m.guarantees.clone(),
    }
}
pub fn acceptance() -> DurationAcceptance {
    DurationAcceptance {
        max_execution_ms: None,
        allow_unbounded: true,
        max_estimate_ms: None,
        allow_unknown_estimate: true,
    }
}
pub fn terms() -> DurationTerms {
    DurationTerms {
        estimate_ms: None,
        max_execution_ms: None,
    }
}
fn base_bytes(entries: &[(Id, u8)]) -> Vec<u8> {
    let mut b = Vec::new();
    for id in [PROVISION, STORE, HOST, ATOM] {
        b.extend(id);
    }
    b.extend(1u64.to_be_bytes());
    b.push(entries.len() as u8);
    for (app, scopes) in entries {
        b.extend(app);
        b.extend(encode(&owner(*app)).unwrap());
        b.extend(alias(*app));
        b.push(*scopes);
    }
    b
}
pub fn provider_for(entries: &[(Id, u8)], duration: DurationAcceptance) -> ProviderPolicy {
    let m = manifest();
    ProviderPolicy {
        host: HostId(HOST),
        provider_authority: AuthorityId([42; 16]),
        generation: 1,
        base_policy_digest: Digest(Sha256::digest(base_bytes(entries)).into()),
        rules: List(vec![ProviderRule {
            operation: m.operation.clone(),
            module: m.module.clone(),
            profile: profile(&m).reference().unwrap(),
            executor: ExecutorId([27; 16]),
            bounds: bounds(),
            permissions: List(vec![]),
            required_guarantees: List(vec![]),
            duration,
            continuation: List(vec![
                ContinuationMode::OriginalProcessOnly,
                ContinuationMode::StopOnAuthorityLoss,
            ]),
        }]),
    }
}
pub fn frame<T: Canonical>(b: &mut Vec<u8>, value: &T) {
    let encoded = encode(value).unwrap();
    b.extend((encoded.len() as u32).to_be_bytes());
    b.extend(encoded);
}
pub fn config_prefix(virgin: bool, entries: &[(Id, u8)], duration: DurationAcceptance) -> Vec<u8> {
    config_prefix_for(virgin, entries, &provider_for(entries, duration))
}
pub fn config_prefix_for(virgin: bool, entries: &[(Id, u8)], provider: &ProviderPolicy) -> Vec<u8> {
    let mut b = WIRE.to_be_bytes().to_vec();
    b.push(if virgin { 1 } else { 2 });
    b.extend(base_bytes(entries));
    frame(&mut b, provider);
    b
}
pub fn config_for(virgin: bool, entries: &[(Id, u8)], duration: DurationAcceptance) -> Vec<u8> {
    let mut b = config_prefix(virgin, entries, duration);
    b.extend([1, 0]); // mandatory, empty observation overlay
    b
}
pub fn task_for(
    app: Id,
    job: Id,
    terms: DurationTerms,
    continuation: ContinuationMode,
) -> TaskRequest {
    let m = manifest();
    TaskRequest {
        key: IdempotencyKey {
            domain: name("compute"),
            owner: owner(app),
            request: RequestId(job),
        },
        requirement: Requirement {
            operation: m.operation.clone(),
            profile: profile(&m).reference().unwrap(),
            required: List(vec![q("hash")]),
            resources: bounds(),
            inputs: List(vec![]),
            parameters: None,
            result_target: None,
            start_window: validity(),
            policy: ExecutionPolicy {
                retry: RetryPolicy::Never,
                payment: PaymentPolicy::FreeOnly,
                duration: terms,
                continuation,
            },
        },
    }
}
pub fn canonical_task() -> Vec<u8> {
    encode(&task_for(
        A,
        JOB,
        terms(),
        ContinuationMode::OriginalProcessOnly,
    ))
    .unwrap()
}
fn credential(purpose: Purpose) -> CredentialContext {
    CredentialContext {
        domain: name("compute"),
        issuer: AuthorityId([41; 16]),
        key: KeyId([2; 16]),
        algorithm: SignatureAlgorithm::Ed25519,
        audience: Audience::Grid,
        audience_id: ServiceId([21; 16]),
        purpose,
        policy_generation: 1,
        validity: validity(),
    }
}
fn control(body: ControlBody, nonce: u8) -> SignedControl {
    SignedControl {
        message: ControlMessage {
            context: ControlContext {
                role: body.role(),
                issuer: AuthorityId([24; 16]),
                key: KeyId([24; 16]),
                algorithm: SignatureAlgorithm::Ed25519,
                grid: ServiceId([21; 16]),
                authority_epoch: 1,
                host: HostId(HOST),
                sender: ServiceId([21; 16]),
                recipient: ServiceId([23; 16]),
                nonce: d(nonce),
                validity: Validity {
                    issued_ms: 11000,
                    expires_ms: 20000,
                },
            },
            body,
        },
        signature: Signature(List(vec![1; 64])),
    }
}
#[derive(Clone)]
pub struct PendingFixture {
    pub history: loxi_worker_sdk::InvocationHistory,
    pub profile: ProfileIdentity,
    pub manifest: Manifest,
    pub executor: ExecutorDescriptor,
    pub authorization: SignedControl,
}
impl PendingFixture {
    pub fn claim(&self, rev: u64, alias: Id) -> Vec<u8> {
        let mut b = rev.to_be_bytes().to_vec();
        b.extend(alias);
        frame(&mut b, &self.history.task);
        frame(&mut b, &self.history.grant);
        frame(&mut b, &self.history.admission);
        frame(&mut b, &self.history.hold);
        frame(&mut b, &self.history.confirm_request);
        frame(&mut b, &self.profile);
        frame(&mut b, &self.manifest);
        frame(&mut b, &self.executor);
        frame(&mut b, &self.authorization);
        b
    }
    pub fn rebind(&mut self) {
        let h = &mut self.history;
        let semantic = h.task.semantic_digest().unwrap();
        h.grant.body.key = h.task.key.clone();
        h.grant.body.requirement_digest = semantic;
        h.admission.body.key = h.task.key.clone();
        h.admission.body.requirement_digest = semantic;
        h.hold.key = h.task.key.clone();
        h.hold.semantic_digest = semantic;
        h.admission.body.grant_digest = digest(&h.grant.body).unwrap();
        h.hold.admission_digest = digest(&h.admission.body).unwrap();
        h.hold.placement = h.admission.body.placement.clone();
        h.hold.resources = h.admission.body.resources.clone();
        let ControlBody::ConfirmRequest(r) = &mut h.confirm_request.message.body else {
            panic!()
        };
        r.correlation = LeaseCorrelation::from_hold(&h.hold).unwrap();
        r.expected_custody_rev = h.hold.placement.expected_custody_rev;
        r.deadline_ms = h.admission.body.dispatch_deadline_ms;
    }
}
pub fn pending_for(
    p: &ProviderPolicy,
    rev: u64,
    alias: Id,
    job: Id,
    intent: Id,
    duration: DurationTerms,
    continuation: ContinuationMode,
) -> PendingFixture {
    let m = manifest();
    let profile = profile(&m);
    let t = task_for(app_for_alias(alias), job, duration.clone(), continuation);
    let grant = SignedOwnerGrant {
        body: OwnerGrant {
            context: credential(Purpose::OwnerGrant),
            grant: GrantId(intent),
            key: t.key.clone(),
            requirement_digest: t.semantic_digest().unwrap(),
            session: d(18),
        },
        signature: Signature(List(vec![1; 64])),
    };
    let mut g = guarantees().0;
    g.push(GuaranteeRef {
        kind: GuaranteeKind::TimeLimit,
        scheme: d(61),
    });
    g.sort_by_key(|x| x.kind);
    let executor = ExecutorDescriptor {
        host: HostId(HOST),
        executor: ExecutorId([27; 16]),
        registration_rev: 1,
        runtime: m.runtime.clone(),
        limits: bounds(),
        permissions: List(vec![]),
        guarantees: List(
            g.into_iter()
                .map(|g| GuaranteeEvidence {
                    kind: g.kind,
                    scheme: g.scheme,
                    evidence: d(62),
                    validity: validity(),
                })
                .collect(),
        ),
        source_kinds: List(vec![SourceKind::Cached]),
        policy_digest: digest(p).unwrap(),
        validity: validity(),
    };
    let resources = ResourceClaim {
        host: HostId(HOST),
        topology_digest: d(30),
        pools: List(vec![PoolCharge {
            pool: PoolId(ATOM),
            axes: List(vec![
                ResourceAmount {
                    kind: ResourceKind::Cpu,
                    unit: Unit::Millicores,
                    amount: 1000,
                },
                ResourceAmount {
                    kind: ResourceKind::Ram,
                    unit: Unit::Bytes,
                    amount: 1 << 20,
                },
            ]),
        }]),
    };
    let auth = ExecutionAuthorization {
        issuer: AuthorityId([24; 16]),
        grid: ServiceId([21; 16]),
        authority_epoch: 1,
        host: HostId(HOST),
        worker: WorkerId([8; 16]),
        executor: executor.executor,
        profile: profile.reference().unwrap(),
        operation: m.operation.clone(),
        manifest_digest: digest(&m).unwrap(),
        descriptor_digest: digest(&executor).unwrap(),
        provision_digest: d(31),
        inventory_digest: d(32),
        topology_digest: resources.topology_digest,
        registry_rev: 1,
        node_policy_rev: p.generation,
        node_policy_digest: digest(p).unwrap(),
        domain_policy_digest: d(33),
        required_axes: List(vec![
            RequiredAxis {
                kind: ResourceKind::Cpu,
                pool: PoolId(ATOM),
            },
            RequiredAxis {
                kind: ResourceKind::Ram,
                pool: PoolId(ATOM),
            },
        ]),
        bounds: bounds(),
        time_limit: duration.max_execution_ms.map(|_| GuaranteeRef {
            kind: GuaranteeKind::TimeLimit,
            scheme: d(61),
        }),
        validity: validity(),
    };
    let placement = Placement {
        grid: auth.grid,
        authority_epoch: auth.authority_epoch,
        host: auth.host,
        worker: auth.worker,
        executor: auth.executor,
        epoch: EpochId([9; 16]),
        report: ReportId([10; 16]),
        connection: ConnectionId([19; 16]),
        seq: 1,
        registry_rev: auth.registry_rev,
        inventory_digest: auth.inventory_digest,
        topology_digest: auth.topology_digest,
        snapshot_digest: d(34),
        expected_custody_rev: rev.max(1),
        node_policy_rev: p.generation,
        node_policy_digest: auth.node_policy_digest,
        announcement_digest: d(35),
        node_report_digest: d(36),
        observation_digest: d(37),
        descriptor_digest: auth.descriptor_digest,
        manifest_digest: auth.manifest_digest,
        provision_digest: auth.provision_digest,
        authorization_digest: digest(&auth).unwrap(),
        grid_ledger_digest: d(38),
        claim_digest: digest(&resources).unwrap(),
    };
    let admission = SignedAdmission {
        body: Admission {
            context: credential(Purpose::Admission),
            key: t.key.clone(),
            grant: grant.body.grant,
            grant_digest: digest(&grant.body).unwrap(),
            requirement_digest: t.semantic_digest().unwrap(),
            profile: profile.reference().unwrap(),
            operation: m.operation.clone(),
            duration,
            continuation,
            capabilities: profile.capabilities.clone(),
            placement: placement.clone(),
            resources: resources.clone(),
            offer_digest: d(39),
            policy_digest: auth.domain_policy_digest,
            lease: LeaseId(intent),
            invocation: InvocationId(intent),
            fence: u64::from(intent[0]).max(1),
            dispatch_deadline_ms: 20000,
        },
        signature: Signature(List(vec![2; 64])),
    };
    let hold = Hold {
        key: t.key.clone(),
        semantic_digest: t.semantic_digest().unwrap(),
        grant: grant.body.grant,
        profile: admission.body.profile.clone(),
        lease: admission.body.lease,
        invocation: admission.body.invocation,
        fence: admission.body.fence,
        admission_digest: digest(&admission.body).unwrap(),
        placement,
        resources,
        recovery_commitment: d(40),
    };
    let confirm_request = control(
        ControlBody::ConfirmRequest(ConfirmRequest {
            correlation: LeaseCorrelation::from_hold(&hold).unwrap(),
            expected_custody_rev: rev.max(1),
            deadline_ms: 20000,
        }),
        51,
    );
    let history = loxi_worker_sdk::InvocationHistory {
        task: t,
        grant,
        admission,
        hold,
        confirm_request,
        confirmation: None,
        intent: None,
        start: None,
        barrier: None,
        settlement_binding: None,
    };
    history.validate().unwrap();
    PendingFixture {
        history,
        profile,
        manifest: m,
        executor,
        authorization: control(ControlBody::ExecutionAuthorization(auth), 52),
    }
}
pub fn default_pending(rev: u64, alias: Id, job: Id, intent: Id) -> PendingFixture {
    pending_for(
        &provider_for(&DEFAULT_APPS, acceptance()),
        rev,
        alias,
        job,
        intent,
        terms(),
        ContinuationMode::OriginalProcessOnly,
    )
}
pub fn correlation(alias: Id, job: Id, intent: Id) -> LeaseCorrelation {
    default_pending(1, alias, job, intent)
        .history
        .correlation()
        .unwrap()
}
pub fn execution_status(app: Id) -> Vec<u8> {
    encode(&correlation(alias(app), JOB, INTENT)).unwrap()
}
