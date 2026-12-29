import json
import os
import pickle
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple, List, Dict

import numpy as np
import pandas as pd
import sklearn
from xgboost import XGBClassifier
from dotenv import load_dotenv
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline


# ============================================================
# 1. CONFIGURATION
# ============================================================
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

DATA_FILE = Path(os.getenv("DATA_FILE") or BASE_DIR / "data" / "train_dataset_main.csv")

model_save_path = Path(
    os.getenv(
        "MODEL_SAVE_PATH",
        str(BASE_DIR / "models" / "xgboost_trained_main.pkl"),
    )
)

RANDOM_STATE = 42
TEST_SIZE = 0.20

LABEL_NAMES = {
    0: "BENIGN",
    1: "BRUTE_FORCE",
    2: "RANSOMWARE",
    3: "UDP_FLOOD",
    4: "SMB_SESSION_FLOOD",
}
CLASS_IDS = list(LABEL_NAMES.keys())

METADATA_COLUMNS = [
    "timestamp_utc",
    "window_id",
    "src_ip",
    "src_port",
    "dst_ip",
]
PROTOCOL_MAP = {
    "TCP": 0,
    "UDP": 1,
    "HOST_ONLY": 2,
    "0": 0,
    "1": 1,
    "2": 2,
    "0.0": 0,
    "1.0": 1,
    "2.0": 2,
}


# ============================================================
# 2. DATA PREPARATION HELPERS
# ============================================================
def encode_protocol_column(frame: pd.DataFrame, source_name: str) -> pd.DataFrame:
    result = frame.copy()
    if "protocol" not in result.columns:
        return result

    raw = result["protocol"].astype("string").str.strip().str.upper()
    mapped = raw.map(PROTOCOL_MAP)
    unknown_mask = raw.notna() & mapped.isna()
    if unknown_mask.any():
        unknown_values = sorted(raw[unknown_mask].unique().tolist())
        raise ValueError(
            f"Cột 'protocol' trong {source_name} có giá trị chưa được ánh xạ: "
            f"{unknown_values}. Hãy bổ sung PROTOCOL_MAP giống nhau cho cả "
            "dữ liệu train và dữ liệu suy luận."
        )

    result["protocol"] = mapped.astype(float)
    return result


def drop_metadata_columns(frame: pd.DataFrame) -> pd.DataFrame:
    return frame.drop(
        columns=[col for col in METADATA_COLUMNS if col in frame.columns]
    ).copy()


def validate_unique_columns(frame: pd.DataFrame, source_name: str) -> None:
    if frame.columns.duplicated().any():
        duplicates = frame.columns[frame.columns.duplicated()].tolist()
        raise ValueError(f"{source_name} có tên cột trùng lặp: {duplicates}")


def convert_training_features(frame: pd.DataFrame) -> pd.DataFrame:
    converted = frame.copy()
    for col in converted.columns:
        original = converted[col]
        numeric = pd.to_numeric(original, errors="coerce")
        invalid = original.notna() & numeric.isna()
        if invalid.any():
            examples = original[invalid].astype(str).head(5).tolist()
            raise ValueError(
                f"Đặc trưng '{col}' trong dữ liệu train chứa giá trị không phải số: "
                f"{examples}. Hãy tiền xử lý/mã hóa trước khi huấn luyện."
            )
        converted[col] = numeric

    return converted.replace([np.inf, -np.inf], np.nan)


def prepare_training_data(data_file: Path) -> Tuple[pd.DataFrame, pd.Series]:
    if not data_file.exists():
        raise FileNotFoundError(
            f"Không tìm thấy dữ liệu train: {data_file}\n"
        )

    df = pd.read_csv(data_file)
    df.columns = df.columns.astype(str).str.strip()
    validate_unique_columns(df, "Dữ liệu train")

    if df.empty:
        raise ValueError("Tệp dữ liệu train không có mẫu nào.")
    if "label" not in df.columns:
        raise ValueError("Tệp dữ liệu train không có cột 'label'.")

    df = df.dropna(subset=["label"]).copy()
    if df.empty:
        raise ValueError("Không còn mẫu nào có nhãn sau khi loại dòng thiếu label.")

    y_numeric = pd.to_numeric(df["label"], errors="raise")
    if not np.isfinite(y_numeric.to_numpy(dtype=float)).all():
        raise ValueError("Cột label chứa giá trị không hữu hạn.")
    if not np.equal(y_numeric.to_numpy(dtype=float), y_numeric.to_numpy(dtype=int)).all():
        raise ValueError("Cột label phải chứa các số nguyên.")

    df["label"] = y_numeric.astype(int)
    if not df["label"].isin(CLASS_IDS).all():
        unknown_labels = sorted(df.loc[~df["label"].isin(CLASS_IDS), "label"].unique().tolist())
        raise ValueError(f"Phát hiện mã nhãn không hợp lệ: {unknown_labels}")

    missing_labels = sorted(set(CLASS_IDS) - set(df["label"].unique()))
    if missing_labels:
        names = [LABEL_NAMES[label_id] for label_id in missing_labels]
        raise ValueError(f"Dữ liệu train đang thiếu các lớp: {names}")

    y = df["label"].copy()
    X = df.drop(columns=["label"]).copy()
    X = drop_metadata_columns(X)
    X = encode_protocol_column(X, source_name="dữ liệu train")
    validate_unique_columns(X, "Đặc trưng train")

    if X.shape[1] == 0:
        raise ValueError("Không còn đặc trưng nào để huấn luyện.")

    X = convert_training_features(X)

    all_missing_cols = X.columns[X.isna().all()].tolist()
    if all_missing_cols:
        print("\nCác cột toàn bộ thiếu dữ liệu sẽ bị loại:")
        print(all_missing_cols)
        X = X.drop(columns=all_missing_cols)

    if X.shape[1] == 0:
        raise ValueError("Không còn đặc trưng hợp lệ sau khi loại cột thiếu dữ liệu.")

    return X, y


# ============================================================
# 3. PKL SAVE/LOAD HELPERS
# ============================================================
def save_model_pkl(
    model: Pipeline,
    save_path: Path,
    feature_columns: List[str],
    label_names: Dict[int, str],
) -> None:
    """Store the scikit-learn Pipeline and metadata inside a .pkl file."""
    if save_path.suffix.lower() != ".pkl":
        raise ValueError(f"model_save_path phải có đuôi .pkl, nhận được: {save_path}")

    save_path.parent.mkdir(parents=True, exist_ok=True)
    
    artifact = {
        "model": model,
        "feature_columns": feature_columns,
        "label_names": label_names,
        "metadata": {
            "artifact_type": "xgboost-pipeline",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "sklearn_version": sklearn.__version__
        }
    }

    with open(save_path, "wb") as f:
        pickle.dump(artifact, f, protocol=4)

    print(f"\nĐã lưu mô hình PKL tại: {save_path.resolve()}")
    print(f"Kích thước tệp: {save_path.stat().st_size / (1024 * 1024):.2f} MB")


def load_model_pkl(save_path: Path) -> Tuple[Pipeline, List[str], Dict[int, str]]:
    """Load a model saved by save_model_pkl."""
    with open(save_path, "rb") as f:
        artifact = pickle.load(f)
        
    return artifact["model"], artifact["feature_columns"], artifact["label_names"]


# ============================================================
# 4. MAIN TRAINING / EVALUATION FLOW
# ============================================================
def main() -> None:
    print("=" * 72)
    print("HUẤN LUYỆN/TEST XGBOOST TỪ train_dataset_main.csv")
    print("=" * 72)

    X, y = prepare_training_data(DATA_FILE)
    feature_columns = X.columns.tolist()

    print("\nTHÔNG TIN DỮ LIỆU")
    print("-" * 72)
    print(f"Tệp dữ liệu duy nhất : {DATA_FILE.resolve()}")
    print(f"Số mẫu               : {len(X)}")
    print(f"Số đặc trưng         : {len(feature_columns)}")
    print("Phân bố nhãn:")
    for label_id, count in y.value_counts().sort_index().items():
        print(f"  {label_id} - {LABEL_NAMES[label_id]}: {count}")

    class_counts = y.value_counts()
    if class_counts.min() < 2:
        raise ValueError("Mỗi lớp cần ít nhất 2 mẫu để chia train/test.")

    n_classes = len(CLASS_IDS)
    n_test = int(np.ceil(len(X) * TEST_SIZE))
    n_train = len(X) - n_test
    if n_test < n_classes or n_train < n_classes:
        raise ValueError(
            "Số mẫu chưa đủ để cả tập train và test có đủ 5 lớp. "
            "Hãy tăng số mẫu hoặc điều chỉnh TEST_SIZE."
        )

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )
    print(f"\nSố mẫu train nội bộ : {len(X_train)}")
    print(f"Số mẫu test nội bộ  : {len(X_test)}")

    
    xgboost_params = {
        "objective": "multi:softprob",  # Trả về xác suất cho từng lớp
        "num_class": n_classes,
        "n_estimators": 250,            # Số lượng cây (boosting rounds)
        "learning_rate": 0.08,          # Tốc độ học (shrinkage)
        "max_depth": 8,                 # Độ sâu tối đa của cây (tăng lên so với mặc định để học quan hệ phức tạp)
        "subsample": 0.8,               # Tỷ lệ lấy mẫu dữ liệu ngẫu nhiên cho mỗi cây (chống overfitting)
        "colsample_bytree": 0.8,        # Tỷ lệ lấy mẫu đặc trưng ngẫu nhiên cho mỗi cây
        "gamma": 0.1,                   # Ngưỡng giảm nhiễu (Minimum loss reduction)
        "min_child_weight": 2,          # Tương đương min_samples_leaf trong RF
        "random_state": RANDOM_STATE,
        "n_jobs": -1,                   # Sử dụng tối đa CPU
        "eval_metric": "mlogloss"
        
    }

    evaluation_model = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("xgb", XGBClassifier(**xgboost_params)),
        ]
    )

    print("\nĐang huấn luyện mô hình đánh giá (XGBoost)...")
    evaluation_model.fit(X_train, y_train)
    y_pred = evaluation_model.predict(X_test)

    accuracy = accuracy_score(y_test, y_pred)
    precision_macro = precision_score(
        y_test, y_pred, labels=CLASS_IDS, average="macro", zero_division=0
    )
    recall_macro = recall_score(
        y_test, y_pred, labels=CLASS_IDS, average="macro", zero_division=0
    )
    f1_macro = f1_score(
        y_test, y_pred, labels=CLASS_IDS, average="macro", zero_division=0
    )
    report = classification_report(
        y_test,
        y_pred,
        labels=CLASS_IDS,
        target_names=[LABEL_NAMES[i] for i in CLASS_IDS],
        digits=4,
        zero_division=0,
    )

    print("\n" + "=" * 72)
    print("KẾT QUẢ TEST NỘI BỘ TỪ train_dataset.csv (XGBOOST)")
    print("=" * 72)
    print(f"Accuracy        : {accuracy:.4f} ({accuracy * 100:.2f}%)")
    print(f"Macro Precision : {precision_macro:.4f} ({precision_macro * 100:.2f}%)")
    print(f"Macro Recall    : {recall_macro:.4f} ({recall_macro * 100:.2f}%)")
    print(f"Macro F1-score  : {f1_macro:.4f} ({f1_macro * 100:.2f}%)")
    print("\nCLASSIFICATION REPORT")
    print(report)

    cm = confusion_matrix(y_test, y_pred, labels=CLASS_IDS)
    cm_df = pd.DataFrame(
        cm,
        index=[f"Actual_{LABEL_NAMES[i]}" for i in CLASS_IDS],
        columns=[f"Predicted_{LABEL_NAMES[i]}" for i in CLASS_IDS],
    )
    print("\nCONFUSION MATRIX")
    print(cm_df.to_string())

    print("\nFALSE POSITIVE RATE (FPR) THEO TỪNG LỚP")
    total = int(cm.sum())
    for i, label_id in enumerate(CLASS_IDS):
        tp = int(cm[i, i])
        fn = int(cm[i, :].sum() - tp)
        fp = int(cm[:, i].sum() - tp)
        tn = total - tp - fn - fp
        denominator = fp + tn
        fpr = fp / denominator if denominator else 0.0
        print(f"{LABEL_NAMES[label_id]:22s}: {fpr:.4f} ({fpr * 100:.2f}%)")

    
    print("\nĐang huấn luyện mô hình cuối cùng trên toàn bộ dữ liệu train...")
    final_model = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("xgb", XGBClassifier(**xgboost_params)),
        ]
    )
    final_model.fit(X, y)

    # Lưu model dưới dạng .pkl
    save_model_pkl(final_model, model_save_path, feature_columns, LABEL_NAMES)

    # Nạp lại để kiểm tra
    reloaded_model, saved_features, saved_labels = load_model_pkl(model_save_path)
    if saved_features != feature_columns or saved_labels != LABEL_NAMES:
        raise RuntimeError("Kiểm tra model .pkl thất bại: metadata không khớp.")
    
    reloaded_predictions = reloaded_model.predict(X_test)
    if not np.array_equal(reloaded_predictions, final_model.predict(X_test)):
        raise RuntimeError("Kiểm tra model .pkl thất bại: kết quả dự đoán không khớp.")
    print("Đã kiểm tra nạp lại model .pkl: thành công.")

    print("\n" + "=" * 72)
    print("HOÀN TẤT")
    print(f"Model đã lưu: {model_save_path.resolve()}")
    print("=" * 72)

if __name__ == "__main__":
    main()
