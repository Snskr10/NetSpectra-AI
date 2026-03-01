# CIC-IDS2017 Preprocessing Report
## Raw Data
- Total rows loaded: 2,830,743
## Label Mapping
- Rows dropped (unmapped labels): 2,227
- Rows dropped (NaN in features): 2,867
## Outlier Clipping (0.5%-99.5% percentile)
- **packets_per_second**: clipped 14,463 values to [0.04, 2000000.00]
- **bytes_per_second**: clipped 13,994 values to [0.00, 31000000.00]

## Final Dataset
- Rows: 2,825,649
### Class Distribution
- BOTNET: 1,956
- BRUTE_FORCE: 13,832
- DOS: 379,737
- NORMAL: 2,271,320
- PORT_SCAN: 158,804
