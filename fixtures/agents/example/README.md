# Fake agents for Reflex tests (v7.0)

FAKE. Every repository, key ID, fingerprint and app ID here is made up; account 111111111111.
No file here holds a secret value: tests build configs with fake tokens at run time.

- `workflows/`: today's workflow files for three repositories of `example-org`.
- `agents.yaml`: which steps are agents (two actions and one model-key secret name).
- `inventory.yaml`: what each Actions secret holds (v5.0's format: key IDs and fingerprints).
- `reach.yaml`: which credentials can read other secrets (v5.0's format).
- `configs/`: two machines' agent configs, with references and one AWS key ID, no values.
- `agents_truth.json`: what `reflex agents inventory` must find.
