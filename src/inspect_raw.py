import pyarrow.parquet as pq, glob
for f in sorted(glob.glob('data/raw/*.parquet')):
    p = pq.ParquetFile(f); names = p.schema_arrow.names
    t = p.read(columns=[c for c in names if c.strip() in ('Timestamp','Label','Source IP')]).to_pandas()
    t.columns = [c.strip() for c in t.columns]
    print(f, p.metadata.num_rows, len(names)); print(t.Label.value_counts(dropna=False).to_dict())
    print(t.Timestamp.iloc[[0, len(t)//2, -1]].tolist(), 'ts_na', t.Timestamp.isna().sum(), 'srcIP', t['Source IP'].nunique())
print(p.schema_arrow.to_string(show_schema_metadata=False))
