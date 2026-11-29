# M2 ML real-library test run

Date: 2026-11-29. Python 3.14, macOS (darwin, arm64).

## Environment

| Package | Version |
|---|---|
| torch | 2.15.0 |
| transformers | 5.24.1 |
| peft | 0.22.0 |
| accelerate | 1.16.0 |
| tokenizers | 0.23.3 |
| huggingface_hub | 2.5.0 |
| scikit-learn | 1.9.1 |
| numpy | 2.5.5 |
| pytest | 9.2.0 |

Install: `pip install -e ".[ml]" pytest torch transformers peft`

## Tests run

- `pytest tests/test_fine_tuning.py tests/test_fine_tuning_trainer_helpers.py tests/test_ml_pipeline.py` -> 189 passed in 29s.
- Note: a dedicated "model-pin" test module does not exist on main (M1 not merged), so none was run.

## Tiny pinned load

- Model `hf-internal-testing/tiny-random-gpt2` at revision `71034c5d8bde858ff824298bdedc65515b97d2b9`: `AutoTokenizer` and `AutoModelForCausalLM` loaded with `revision=`, 111968 parameters.
- peft LoRA (r=2, target `c_attn`) on a locally built 1-layer GPT2: forward+backward OK, 128 trainable of 5,552 params.

## Caveats

- Existing fine-tuning tests mostly mock torch/transformers; the tiny load above is the only real-library exercise.
- `fine_tuning_trainer.py` does not pass a revision to `from_pretrained`.
