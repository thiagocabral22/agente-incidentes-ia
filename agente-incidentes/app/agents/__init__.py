"""AI agents (Redator and Revisor) and the pluggable engine they share.

Agents never talk to an inference provider directly: they call
:func:`app.agents.base.generate`, which is the single integration point with
the AI engine.
"""
