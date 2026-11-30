#!/usr/bin/env python3
"""Real DUM/TCP reg-event outcome tests; mutations change diagnostic code only."""
import importlib.util
from pathlib import Path
app = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('flow', app/'tests/registration-flow-host-test.py')
flow = importlib.util.module_from_spec(spec);spec.loader.exec_module(flow)
header = (app/'jni/subscription_diagnostics.h').read_text()
mutants = {
    'retirement-not-retained': ('if (mHaveLive) { mRetired.push_back', 'if (false) { mRetired.push_back'),
    'stale-marked-live': ('return {"REG_STALE", "RETIRED_SUBSCRIPTION"}', 'return {"REG_LIVE", "RETIRED_SUBSCRIPTION"}'),
    'success-code-lost': ('if (code == 200) return "S200";', 'if (code == 200) return "S2XX";'),
    'wrong-notify-local-tag': ('msg.header(h_CallId).value(), msg.header(h_To).param(p_tag)', 'msg.header(h_CallId).value(), msg.header(h_From).param(p_tag)'),
    '481-reason-lost': ('"RETIRED_SUBSCRIPTION"', '"NO_MATCHING_SUBSCRIPTION"'),
}
result = flow.run(flow.SOURCE, header)
assert result.returncode == 0, 'baseline wire/diagnostic assertions failed'
print(result.stdout.strip())
for name, (before, after) in mutants.items():
    assert header.count(before) == 1, name
    result = flow.run(flow.SOURCE, header.replace(before, after))
    assert result.returncode != 0 and 'FAIL ' in result.stderr, name
    print('CAUGHT', name)
result = flow.run(flow.SOURCE.replace('mSubscriptionDiagnostics.observe(message, stage);', '(void)message; (void)stage;'), header)
assert result.returncode != 0 and 'FAIL ' in result.stderr, 'production observer wiring mutation survived'
print('CAUGHT production-observer-wiring')
assert all(word not in header for word in ('printf(', 'std::cout', 'encoded(', 'LOGI('))
print('PASS enum-only subscription logging: real wire flows; 6/6 mutations caught')
