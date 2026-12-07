# Integrated two-model phishing detector

## Models
- `model.pkl`: 30-feature model for websites that can actually be fetched.
- `url_model.pkl`: URL-only fallback model for websites that cannot be fetched.

## Important
The provided `Training_Dataset.arff` contains the 30 encoded features and labels,
but not the original raw URLs. Therefore the fallback model is trained from the
9 URL-derived columns already present in that dataset. It does not use HTML,
WHOIS, or SSL features.

## Run
Put the files in your project:
- `app.py`
- `feature_extraction.py`
- `train_model.py`
- `model.pkl`
- `url_model.pkl`
- `templates/index.html`
- `data/Training_Dataset.arff`

Then:
```powershell
python train_model.py
python app.py
```

The training script prints the held-out accuracy for both models.
