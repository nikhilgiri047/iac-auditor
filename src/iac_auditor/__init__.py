"""IaC Intelligence Auditor — static analysis for Terraform, Kubernetes and Dockerfiles."""

from .config import settings
from .engine import ScanResult, run_scan
from .parsing.loader import ParsedProject, Resource, load_path, parse_files

__version__ = settings.version

__all__ = [
    "ParsedProject",
    "Resource",
    "ScanResult",
    "__version__",
    "load_path",
    "parse_files",
    "run_scan",
    "settings",
]
