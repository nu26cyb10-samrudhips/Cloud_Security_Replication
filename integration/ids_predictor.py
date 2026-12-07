
# Purpose: Load the LightGBM IDS model and matching preprocessor,
# predict one network record, and calculate its estimated risk score.

from pathlib import Path
import joblib
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = PROJECT_ROOT / "results/models/lightgbm_accuracy_best.pkl"
PREPROCESSOR_PATH = PROJECT_ROOT / "results/preprocessing/lightgbm_accuracy_preprocessor.pkl"
ENCODER_PATH = PROJECT_ROOT / "results/preprocessing/label_encoder.pkl"


def load_ids_objects():
    model = joblib.load(MODEL_PATH)
    preprocessor = joblib.load(PREPROCESSOR_PATH)
    label_encoder = joblib.load(ENCODER_PATH)

    return model, preprocessor, label_encoder


def predict_traffic(input_data):
    model, preprocessor, label_encoder = load_ids_objects()

    input_df = pd.DataFrame([input_data])

    expected_columns = list(preprocessor.feature_names_in_)

    missing_columns = [
        col for col in expected_columns if col not in input_df.columns
    ]

    if missing_columns:
        raise ValueError(f"Missing features: {missing_columns}")

    input_df = input_df[expected_columns]

    processed_data = preprocessor.transform(input_df)

    # Predict attack category and class probabilities
    prediction = model.predict(processed_data)
    probabilities = model.predict_proba(processed_data)[0]

    predicted_category = label_encoder.inverse_transform(
        prediction.astype(int)
    )[0]

    # Find probability of Normal traffic
    normal_index = list(label_encoder.classes_).index("Normal")
    normal_probability = float(probabilities[normal_index])

    # Estimated risk score
    risk_score = 1.0 - normal_probability

    # Select encryption strength
    encryption_algorithm = (
        "AES-128-GCM" if risk_score < 0.70 else "AES-256-GCM"
    )

    return {
        "prediction": predicted_category,
        "normal_probability": normal_probability,
        "risk_score": risk_score,
        "encryption": encryption_algorithm
    }
