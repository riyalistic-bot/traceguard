# FindIt AI — AI-Based Lost & Found

An AI system that matches lost items to found items using photo similarity, combined
with location and time signals. Built with a CLIP-backed Siamese comparison head,
FastAPI, and PostgreSQL + pgvector.

## Why this architecture

Training a Siamese network from raw pixels needs thousands of matched image pairs —
far more than a college campus generates in a year. Instead, this project uses a
**frozen pretrained CLIP encoder** as the visual backbone (it already understands
general object similarity) and trains only a small **comparison head** on top. This
gives good matches from day one and can be fine-tuned further as real campus data
accumulates.

```
Lost photo ─┐
            ├─> CLIP encoder ─> embeddings ─> Siamese head ─> image similarity
Found photo ┘                                                       │
                                                                      v
                          location decay + time decay + category ─> final score
                                                                      │
                                                                      v
                                          pgvector nearest-neighbor ranking
```

## Project structure

```
findit-ai/
├── app/
│   ├── main.py          FastAPI app and endpoints
│   ├── model.py          CLIP embedding + Siamese comparison head
│   ├── matching.py       Score fusion: image + location + time + category
│   ├── database.py       SQLAlchemy models + pgvector setup
│   └── schemas.py        Pydantic request/response models
├── requirements.txt
├── .env.example
└── README.md
```

## Setup

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Postgres with pgvector extension must be running; see .env.example
createdb findit
psql findit -c "CREATE EXTENSION IF NOT EXISTS vector;"

cp .env.example .env   # fill in DATABASE_URL

uvicorn app.main:app --reload
```

Visit `http://localhost:8000/docs` for the interactive API docs.

## Core endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/lost` | Submit a lost item report (photo + metadata) |
| POST | `/found` | Submit a found item report (photo + metadata) |
| GET | `/matches/{item_id}` | Get ranked candidate matches for a report |
| POST | `/confirm/{lost_id}/{found_id}` | Human-confirm a match |

## Training / fine-tuning the comparison head

`app/model.py` includes a `train_head()` function stub. Once you've collected pairs
of images (same object photographed twice = positive pair, different objects =
negative pair), you can fine-tune the comparison head with **contrastive loss**.
Start with 150-300 pairs; even a small labeled set noticeably sharpens matches
compared to the zero-shot CLIP similarity baseline.

## Roadmap

- [x] Backbone + comparison head architecture (zero-shot, works immediately)
- [x] Score fusion (image + location + time + category)
- [x] REST API skeleton with pgvector storage
- [ ] Object detection/cropping preprocessing (YOLOv8n) to isolate items from background
- [ ] Collect campus dataset, fine-tune comparison head with contrastive loss
- [ ] Learn score-fusion weights via logistic regression on confirmed matches
- [ ] Frontend (report submission + match review UI)
- [ ] Deploy to campus (Docker + reverse proxy)

## Evaluation

When writing up results for your report, precision@k (of the top-k suggested matches,
how many are true positives) is a natural metric, along with mean reciprocal rank of
the correct match among suggestions.
