"""The scope contract rejects unknown keys at every level.

A misspelled key must never be silently ignored: `paths_exlude` instead of
`paths_exclude` used to parse clean, pass `rampart init`, and drop the exclusion,
which widens what the engagement is allowed to touch.
"""

import pathlib

import pytest

from rampart.schemas.scope import EngagementScope, ScopeError

BASE = """apiVersion: security-agent/v1
kind: EngagementScope
authorization:
  owner: "o@example.com"
  authorized_by: "c@example.com"
  ticket: "T-1"
  attestation: "I own this target."
  expires: "2099-01-01T00:00:00Z"
scope:
  in_scope:
    - host: "127.0.0.1"
      ports: [18100]
      paths_include: ["/**"]
      methods: ["GET"]
  out_of_scope:
    paths_exclude: ["/api/admin/**"]
    hosts_exclude: ["prod.example.com"]
  resolved_ip_allowlist: ["127.0.0.1/32"]
limits:
  max_total_requests: 5000
action_policy:
  default_tier_ceiling: 1
test_accounts:
  - id: user_a
    role: customer
    secret_ref: "vault://t/user_a"
notify:
  on_start: ["o@example.com"]
  kill_switch_contact: "o@example.com"
"""


def parse(text: str) -> EngagementScope:
    return EngagementScope.from_text(text)


def test_baseline_parses():
    sc = parse(BASE)
    assert sc.paths_exclude == ["/api/admin/**"]
    assert not sc.validate()


@pytest.mark.parametrize(
    "old,new,key",
    [
        # the hole from the review: a misspelled exclusion used to vanish silently
        ('paths_exclude: ["/api/admin/**"]', 'paths_exlude: ["/api/admin/**"]', "paths_exlude"),
        ('hosts_exclude: ["prod.example.com"]', 'host_exclude: ["prod.example.com"]', "host_exclude"),
        ("paths_include: [", "path_include: [", "path_include"),
        ('ticket: "T-1"', 'ticket_note: "T-1"', "ticket_note"),
        ('expires: "2099', 'expiry: "2099', "expiry"),
        ('attestation: "I own', 'atestation: "I own', "atestation"),
        ('resolved_ip_allowlist: ["127.0.0.1/32"]', 'resolved_ips: ["127.0.0.1/32"]', "resolved_ips"),
        ('default_tier_ceiling: 1', 'tier_ceiling: 1', "tier_ceiling"),
        ("secret_ref: ", "secret_reference: ", "secret_reference"),
        ('kill_switch_contact: "o@example.com"', 'kill_switch: "o@example.com"', "kill_switch"),
        ("on_start: ", "onstart: ", "onstart"),
    ],
)
def test_unknown_key_rejected(old, new, key):
    text = BASE.replace(old, new)
    assert text != BASE, f"fixture did not change for {key}"
    with pytest.raises(ScopeError) as exc:
        parse(text)
    assert key in str(exc.value), f"error should name the offending key {key!r}: {exc.value}"


@pytest.mark.parametrize("key", ["scop", "authorisation", "limitsx", "test_account", "notif"])
def test_unknown_top_level_key_rejected(key):
    text = BASE.replace(f"\n{key if key != 'limitsx' else 'limits'}:", f"\n{key}:", 1)
    if text == BASE:  # section not present under that name; append instead
        text = BASE + f"{key}: {{}}\n"
    with pytest.raises(ScopeError) as exc:
        parse(text)
    assert key in str(exc.value)


def test_unknown_key_in_in_scope_entry_rejected():
    text = BASE.replace('      methods: ["GET"]', '      methods: ["GET"]\n      path_exclude: ["/x"]')
    with pytest.raises(ScopeError) as exc:
        parse(text)
    assert "path_exclude" in str(exc.value)


def test_every_shipped_scope_still_parses():
    root = pathlib.Path(__file__).resolve().parents[1]
    fixtures = [
        root / "examples/demo_target/rampart.scope.yaml",
        root / "rampart.scope.example.yaml",
        root / "benchmarks/fixtures/juiceshop-rampart.scope.yaml",
        root / "benchmarks/fixtures/vampi-rampart.scope.yaml",
        root / "fuzz/seeds/scope_contract/demo.yaml",
        root / "fuzz/seeds/scope_contract/minimal.yaml",
    ]
    for path in fixtures:
        assert EngagementScope.from_file(str(path)).in_scope, path
