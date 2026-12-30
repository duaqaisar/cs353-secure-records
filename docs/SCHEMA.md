# Input schema

The engine reads five CSV files from the data folder. Rows that fail validation are reported in `data_quality.csv` and skipped. The run never stops because of one bad row.

## assets.csv
| Field | Meaning | Allowed values / rule |
|---|---|---|
| asset_id | Unique name of the protected asset | unique identifier; not checked against other files |
| owner | Team responsible for the asset | text |
| confidentiality | How sensitive the data is | H, M or L |
| integrity | How much the data must stay unchanged | H, M or L |
| availability | How much the asset must stay reachable | H, M or L |

## events.csv
| Field | Meaning | Allowed values / rule |
|---|---|---|
| event_id | Unique identifier of one event | unique; duplicates keep the first row, later copies are reported |
| timestamp | When the event happened | normalized to UTC; a timestamp with no offset is assumed UTC and flagged |
| type | Kind of event, such as a login or a service start | text, for example login, authz, service_start, file_change |
| source | Where the event was recorded | text, for example local or web01 |
| account | The account that performed the action | text |
| outcome | Whether the action succeeded | success or failure; any other value is rejected |
| resource | What the action touched | optional text |
| severity | How serious the event is | optional; low, medium, high or critical; any other value is rejected |

## checks.csv
| Field | Meaning | Allowed values / rule |
|---|---|---|
| check_id | Unique identifier of one security check | unique identifier |
| asset_id | The asset the check covers | not checked against assets.csv |
| outcome | Result of the check | pass, fail or warn; any other value is rejected |
| timestamp | When the check ran | normalized to UTC |
| evidence_id | The evidence supporting the check | linked to an evidence file; if that file fails the manifest check, the check is marked invalid |

## risks.csv
| Field | Meaning | Allowed values / rule |
|---|---|---|
| risk_id | Unique identifier of the risk | unique identifier |
| asset_id | The asset the risk affects | not checked against assets.csv |
| finding | Short description of the weakness | text |
| likelihood | How likely the risk is to occur | integer 1 to 5; rejected if missing, not an integer, or out of range |
| impact | How much damage it would cause | integer 1 to 5; rejected if missing, not an integer, or out of range |
| evidence | Evidence supporting the finding | evidence ID, or SIMULATED with a description |

## controls.csv
| Field | Meaning | Allowed values / rule |
|---|---|---|
| control_id | Unique identifier of the improvement | required; duplicates keep the first row |
| cost | Effort credits the control takes | required; positive integer; any other value is rejected |
| benefits | Risk reduction the control gives, per risk | required; format risk_id=benefit;risk_id=benefit; a benefit above the risk score is rejected |
| dependencies | Controls that must be selected with this one | optional; control IDs separated by ; ; an unknown control is rejected |
| conflicts | Controls that cannot be selected with this one | optional; control IDs separated by ; |
