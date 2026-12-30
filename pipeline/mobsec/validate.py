"""Validation stage (placeholder).

Validation is not implemented yet: every finding is marked
'belum_divalidasi' (not yet validated) and passed through unchanged. A
validator can be plugged in later with --validator module:function; the
function receives the finding list and returns it with validation_status
(one of STATUSES, the terms of spec S-04) set on each finding.
"""
import importlib

PENDING = 'belum_divalidasi'
STATUSES = {'terkonfirmasi', 'tidak_terkonfirmasi',
            'perlu_pemeriksaan_lanjutan', PENDING}


def load(spec):
    """Load 'package.module:function'."""
    module_name, _, func = spec.partition(':')
    if not module_name or not func:
        raise ValueError(f'expected module:function, got {spec!r}')
    return getattr(importlib.import_module(module_name), func)


def passthrough(findings):
    for finding in findings:
        finding['validation_status'] = PENDING
        finding['validator'] = 'none'
        finding['validation_notes'] = 'Validation stage not implemented yet.'
        finding['validated_at'] = None
    return findings


def validate(findings, spec=None):
    """Run the validator named by spec, or the pass-through stub."""
    validator = load(spec) if spec else passthrough
    findings = validator(findings)
    for finding in findings:
        if finding.get('validation_status') not in STATUSES:
            raise ValueError(
                f'validator returned status {finding.get("validation_status")!r}'
                f' for {finding["issue_key"]}')
    return findings, (spec or 'none')
