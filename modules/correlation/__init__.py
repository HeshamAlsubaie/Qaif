"""Layer-4 correlation modules: graph build, timeline, attribution, campaign.

A correlation module READS the Layer-2/3 output persisted in Postgres (the source of truth) and
projects or correlates it — it never re-runs an ingestion/analysis module or calls the Layer-5
agent (§4 downward-only dependency).
"""
