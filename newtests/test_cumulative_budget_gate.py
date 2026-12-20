"""Offline checks for the no-cumulative-stop execution policy.

The cumulative fields remain readable for historical reporting, but they must
never stop a run or lane. Context-window rotation is tested separately through
the lane context helper.
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "platform" / "backend"


def _stub(name, **attrs):
    module = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


class _Run:
    def __init__(self, **kwargs):
        self.id = 1
        self.status = "paused"
        self.phase = "phase_0"
        self.progress = {}
        self.budget_used = 0
        self.budget_limit = 0
        self.started_at = ""
        self.project_id = 1
        self.project = None
        for key, value in kwargs.items():
            setattr(self, key, value)


class CumulativeBudgetPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved = {name: sys.modules.get(name)
                      for name in ("engine", "quota", "llm", "models", "store", "takeover")}

        _stub("engine", _model_hold_active=lambda run: False,
              _coverage_terminal=lambda session, run: False)
        _stub("quota", classify=lambda reason: {"kind": "other"},
              status=lambda provider: None)
        _stub("llm", LLMError=type("LLMError", (Exception,), {}),
              QuotaExhausted=type("QuotaExhausted", (Exception,), {}),
              chat_with_tools=lambda *a, **k: {})
        _stub("models", AgentGroup=object, Coverage=object, Finding=object,
              Run=object, RunStatus=types.SimpleNamespace(
                  running="running", paused="paused", imported="imported",
                  blocked="blocked", failed="failed"))
        _stub("store", SessionLocal=lambda: None,
              append_event=lambda *args, **kwargs: None,
              get_provider_key=lambda provider: "",
              pick_run_provider=lambda *a, **k: None,
              reasoning_effort=lambda session, provider: None,
              resume_run=lambda session, run: None)
        _stub("takeover", gate_block_reason=lambda run: "")

        spec = importlib.util.spec_from_file_location("executor", BACKEND / "executor.py")
        cls.executor = importlib.util.module_from_spec(spec)
        sys.modules["executor"] = cls.executor
        spec.loader.exec_module(cls.executor)
        cls.executor._has_hit = lambda session, run: False
        cls.executor._wallet_empty = lambda session, run: (False, {"available": False})

    @classmethod
    def tearDownClass(cls):
        for name, module in cls._saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
        sys.modules.pop("executor", None)

    def test_legacy_caps_are_metadata_only(self):
        run = _Run(
            budget_used=10 ** 9,
            started_at="not-a-timestamp",
            progress={"cumulative_token_cap": 1, "cumulative_hours_cap": 1},
        )
        exhausted, detail = self.executor.cumulative_gate(run)
        self.assertTrue(exhausted)
        self.assertEqual(detail["kind"], "token")
        self.assertTrue(self.executor._should_keep_alive(None, run, "达到轮次上限"))
        self.assertNotIn("auto_hold", run.progress)

    def test_legacy_budget_hold_is_cleared_without_grant(self):
        run = _Run(
            budget_used=10 ** 9,
            progress={
                "auto_hold": self.executor.BUDGET_HOLD,
                "cumulative_token_cap": 1,
                "cumulative_hours_cap": 1,
            },
        )
        self.assertTrue(self.executor._should_keep_alive(None, run, "达到轮次上限"))
        self.assertNotIn("auto_hold", run.progress)
        self.assertEqual(run.progress["cumulative_token_cap"], 1)
        self.assertEqual(run.progress["cumulative_hours_cap"], 1)

if __name__ == "__main__":
    unittest.main()
