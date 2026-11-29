"""Download and verify the PhiUSIIL_cleaned dataset from Hugging Face."""
import numpy as np
import pandas as pd
from huggingface_hub import snapshot_download

LOCAL_DIR = "datasets/PhiUSIIL"

if __name__ == "__main__":
    snapshot_download(
        repo_id="it4lia/PhiUSIIL_cleaned",
        repo_type="dataset",
        local_dir=LOCAL_DIR,
    )
    print("Dataset downloaded successfully!")

    X = np.load(f"{LOCAL_DIR}/phiusiil_clean_X.npy")
    y = np.load(f"{LOCAL_DIR}/phiusiil_clean_y.npy")
    metadata = pd.read_parquet(f"{LOCAL_DIR}/phiusiil_clean_metadata.parquet")

    print("Features:", X.shape)
    print("Labels:", y.shape)
    print("Metadata:", metadata.shape)
    print("First 5 labels:", y[:5])
