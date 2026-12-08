# ATT&CK Technique Mapper

Final project for CS 6339 (AI Systems and Applications). The program reads a short description of attacker behavior (one or two sentences from a threat report) and returns the matching MITRE ATT&CK techniques, each with a justification grounded in the official technique text. It combines retrieval-augmented generation (RAG) with a BM25 retriever and an AI judge that checks the answers.

## How it works

1. **Knowledge base:** MITRE's public ATT&CK Enterprise v20.1 file (STIX 2.1), cut into one chunk per technique or sub-technique.
2. **Retriever:** a BM25 (term-based) index over the chunks. The 10 best chunks for a description are retrieved.
3. **RAG:** only the retrieved chunks go into the prompt. The model answers with JSON (at most 3 matches) or `NO_MATCH`.
4. **Code checks:** valid JSON, only retrieved IDs, and a quote that really comes from the technique definition. A failed check runs the prompt once more.
5. **AI as a judge:** a second prompt checks that every justification is supported and really explains the match.
6. **Tests:** the 6 test inputs of the project proposal, plus a check of every step.

## Setup

```
pip install rank_bm25 python-dotenv langchain langchain-google-genai
```

Create a file named `.env` next to `attack_mapper.py` that contains your own Google API key:

```
GOOGLE_API_KEY=your-key-here
```

The `.env` file is not part of this repository and is listed in `.gitignore`, so a key is never uploaded. The first run downloads MITRE's ATT&CK data (about 55 MB) into the same folder.

## Run

```
python attack_mapper.py                                          # runs all tests
python attack_mapper.py "what the attacker did"                  # maps one description
python attack_mapper.py --judge "what the attacker did"          # maps it, then the AI judge checks the answer
python attack_mapper.py --show-prompt "what the attacker did"    # also prints the prompt that RAG builds
```

The full run prints a summary line such as `RESULT: 17/17 tests passed`. The model's answers can vary between runs.

## Data and notices

Data: MITRE ATT&CK(R) Enterprise v20.1 (STIX 2.1 file) from https://github.com/mitre-attack/attack-stix-data, used under the ATT&CK Terms of Use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

© 2015 - 2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.
