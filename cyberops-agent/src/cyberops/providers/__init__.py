"""LLM provider abstraction.

OmniRoute is mandatory for actual assessments (see providers/omniroute.py
and the agent CLI); the active agent path has no mock fallback.
MockProvider exists for automated tests only and must never be selected
as a production provider.
"""
