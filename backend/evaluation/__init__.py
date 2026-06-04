"""Evaluation framework for the S3 recon pipeline.

Package layout:
  - ground_truth: controlled dataset provisioning + registration
  - metrics:      confusion-matrix / Wilson CI / F1 / Kappa computations
  - baselines:    adapters for S3Scanner, CloudBrute
  - ai_validation: token-saving vs recall tradeoff analysis
  - reliability:   reproducibility + failure-injection tests

CLI entry point: ``python -m evaluation.run``
"""

__version__ = "0.1.0"
