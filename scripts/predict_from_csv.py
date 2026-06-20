from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ids_lab.core.config import (
    BINARY_MODEL_PATH,
    BINARY_SCALER_PATH,
    BINARY_FEATURE_COLS_PATH,
    MULTICLASS_MODEL_PATH,
    MULTICLASS_SCALER_PATH,
    MULTICLASS_FEATURE_COLS_PATH,
    MULTICLASS_LABEL_ENCODER_PATH,
    LABEL_MAP_PATH,
    MULTICLASS_THRESHOLDS_PATH,
)
from pipeline.run_inference import run_inference


def main() -> None:
    parser = argparse.ArgumentParser(description="Predict from extracted feature CSV")
    parser.add_argument("--input-csv", required=True, help="Path to features CSV")
    parser.add_argument("--output-json", required=True, help="Path to save prediction JSON")
    parser.add_argument(
        "--binary-model",
        default=str(BINARY_MODEL_PATH),
    )
    parser.add_argument(
        "--binary-scaler",
        default=str(BINARY_SCALER_PATH),
    )
    parser.add_argument(
        "--feature-cols",
        default=str(BINARY_FEATURE_COLS_PATH),
    )
    parser.add_argument(
        "--multiclass-model",
        default=str(MULTICLASS_MODEL_PATH),
    )
    parser.add_argument(
        "--multiclass-scaler",
        default=str(MULTICLASS_SCALER_PATH),
    )
    parser.add_argument(
        "--multiclass-feature-cols",
        default=str(MULTICLASS_FEATURE_COLS_PATH),
    )
    parser.add_argument(
        "--label-encoder",
        default=str(MULTICLASS_LABEL_ENCODER_PATH),
    )
    parser.add_argument(
        "--label-map",
        default=str(LABEL_MAP_PATH),
    )
    parser.add_argument(
        "--multiclass-thresholds",
        default=str(MULTICLASS_THRESHOLDS_PATH),
    )
    parser.add_argument("--binary-threshold", type=float, default=0.5)
    parser.add_argument("--multiclass-min-confidence", type=float, default=0.35)
    parser.add_argument("--multiclass-min-margin", type=float, default=0.08)
    args = parser.parse_args()

    multiclass_model = args.multiclass_model if Path(args.multiclass_model).exists() else None
    multiclass_scaler = args.multiclass_scaler if Path(args.multiclass_scaler).exists() else None
    multiclass_feature_cols = args.multiclass_feature_cols if Path(args.multiclass_feature_cols).exists() else None
    label_encoder = args.label_encoder if Path(args.label_encoder).exists() else None
    label_map = args.label_map if Path(args.label_map).exists() else None
    multiclass_thresholds = args.multiclass_thresholds if Path(args.multiclass_thresholds).exists() else None

    result = run_inference(
        input_csv=args.input_csv,
        binary_model_path=args.binary_model,
        binary_scaler_path=args.binary_scaler if Path(args.binary_scaler).exists() else None,
        feature_cols_path=args.feature_cols,
        multiclass_model_path=multiclass_model,
        multiclass_scaler_path=multiclass_scaler,
        multiclass_feature_cols_path=multiclass_feature_cols,
        label_encoder_path=label_encoder,
        label_map_path=label_map,
        binary_threshold=args.binary_threshold,
        multiclass_thresholds_path=multiclass_thresholds,
        multiclass_min_confidence=args.multiclass_min_confidence,
        multiclass_min_margin=args.multiclass_min_margin,
    )

    output_path = Path(args.output_json).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    print(
        json.dumps(
            {
                "ok": True,
                "output_json": str(output_path),
                "binary_decision": result.get("binary_decision"),
                "pred_label": result.get("multiclass_label"),
                "confidence": result.get("binary_attack_confidence"),
                "n_windows": result.get("n_windows"),
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
