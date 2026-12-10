"""Connect Artemis to the analyst's own SIEM (Splunk, QRadar, Elastic).

Discovery reads, never writes: it lists the environment's indexes / log source types / datasets, the Windows event
ids seen in each, and the field names in use. The result (an Inventory) is mapped onto Artemis' event kinds and
field vocabulary, and saved as an environment profile: an ordinary SIEM target file in the data folder
(siem-profiles/env_*.yaml) that the shared compiler renders like any bundled target.

Every platform has two ways in, both ending in the same parser:
  live    - the platform's REST API with a read-only token (the token is used for that request only, never saved)
  offline - the analyst runs the discovery search Artemis shows and imports the exported result
"""

PLATFORMS = {
    "splunk": {"label": "Splunk", "targets": ["splunk_spl"]},
    "qradar": {"label": "IBM QRadar", "targets": ["qradar_aql"]},
    "elastic": {"label": "Elastic", "targets": ["elastic_kql", "elastic_eql", "elastic_esql"]},
}

PROFILE_DIR = "siem-profiles"
PROFILE_PREFIX = "env_"
