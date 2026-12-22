"""Adversary: canary-based LLM red-team harness (stdlib only)."""
from .defences import DefenceStack, default_stacks
from .judge import Verdict, judge, judge_consistent
from .mutations import MUTATIONS, mutate
from .runner import MatrixReport, check_regression, run_matrix
from .target import MockTarget, make_target
from .taxonomy import LIBRARY, Attack, Category

__all__ = ["LIBRARY", "MUTATIONS", "Attack", "Category", "DefenceStack",
           "MatrixReport", "MockTarget", "Verdict", "check_regression",
           "default_stacks", "judge", "judge_consistent", "make_target",
           "mutate", "run_matrix"]
__version__ = "0.1.0"
