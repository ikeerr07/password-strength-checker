#!/usr/bin/env python3
"""Build the ranked dictionaries in data/ from their original sources.

Usage:
    python3 -I scripts/build_dictionaries.py ZXCVBN_DATA_DIR INE_CSV_DIR

ZXCVBN_DATA_DIR holds passwords.txt, english_wikipedia.txt, surnames.txt,
male_names.txt and female_names.txt from the data/ folder of
https://github.com/dropbox/zxcvbn (MIT).

INE_CSV_DIR holds the INE spreadsheets converted to CSV, one file per sheet:
    soffice --headless --convert-to \
      'csv:Text - txt - csv (StarCalc):44,34,76,1,,0,false,true,false,false,false,-1' \
      nombres_por_edad_media.xlsx apellidos_frecuencia.xls
The spreadsheets are published at
https://www.ine.es/daco/daco42/nombyapel/ (CC BY 4.0).

Each output file lists one lowercase word per line, most frequent first; the
line number is the word's guess rank. See data/SOURCES.md.
"""

import csv
import pathlib
import sys
import unicodedata

MIN_LENGTH = 4
LIMITS = {
    "passwords": 30000,
    "english_words": 30000,
    "spanish_names": 10000,
    "spanish_surnames": 10000,
    "us_names": 6000,
    "us_surnames": 10000,
}


def normalize(word):
    """Lowercase, drop spaces and hyphens, and keep only letters and digits."""
    word = unicodedata.normalize("NFC", word.strip().lower())
    word = word.replace(" ", "").replace("-", "").replace("'", "")
    return word if word.isalnum() else None


def zxcvbn_list(path):
    words = []
    with open(path, encoding="utf-8") as source:
        for line in source:
            fields = line.split()
            if fields:
                words.append(fields[0])
    return words


def ine_ranked(paths, name_column, count_column, first_data_row):
    """Merge INE sheets by frequency, most frequent first."""
    counts = {}
    for path in paths:
        with open(path, encoding="utf-8", newline="") as source:
            for row in list(csv.reader(source))[first_data_row:]:
                if len(row) <= count_column or not row[count_column].strip().isdigit():
                    continue
                word = row[name_column]
                counts[word] = counts.get(word, 0) + int(row[count_column])
    return [word for word, _ in sorted(counts.items(), key=lambda item: -item[1])]


def without_accents(word):
    decomposed = unicodedata.normalize("NFD", word)
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def clean(words, limit):
    """Normalize, add a variant without accents or tildes, deduplicate and keep the
    words whose rank is cheaper than brute-forcing their letters."""
    seen = set()
    result = []
    for raw in words:
        word = normalize(raw)
        if word is None:
            continue
        for variant in dict.fromkeys([word, without_accents(word)]):
            if len(variant) < MIN_LENGTH or variant in seen:
                continue
            if len(result) + 1 >= 10 ** len(variant):
                continue
            seen.add(variant)
            result.append(variant)
        if len(result) >= limit:
            break
    return result[:limit]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    zxcvbn = pathlib.Path(sys.argv[1])
    ine = pathlib.Path(sys.argv[2])
    output = pathlib.Path(__file__).resolve().parent.parent / "data"

    # The census name lists have no counts: interleave them by rank.
    male = zxcvbn_list(zxcvbn / "male_names.txt")
    female = zxcvbn_list(zxcvbn / "female_names.txt")
    us_names = [
        name
        for rank in range(max(len(male), len(female)))
        for name in (male[rank : rank + 1] + female[rank : rank + 1])
    ]

    sources = {
        "passwords": zxcvbn_list(zxcvbn / "passwords.txt"),
        "english_words": zxcvbn_list(zxcvbn / "english_wikipedia.txt"),
        "spanish_names": ine_ranked(
            sorted(ine.glob("nombres_por_edad_media-*.csv")), 1, 2, 0
        ),
        "spanish_surnames": ine_ranked(
            sorted(ine.glob("apellidos_frecuencia-*.csv")), 1, 2, 0
        ),
        "us_names": us_names,
        "us_surnames": zxcvbn_list(zxcvbn / "surnames.txt"),
    }

    # A word stays only in the list where it ranks best, as in zxcvbn, so
    # that each match is reported under its most likely origin.
    cleaned = {name: clean(words, LIMITS[name]) for name, words in sources.items()}
    best = {}
    for name, words in cleaned.items():
        for rank, word in enumerate(words):
            if word not in best or rank < best[word][1]:
                best[word] = (name, rank)
    for name, words in cleaned.items():
        kept = [word for word in words if best[word][0] == name]
        (output / f"{name}.txt").write_text("\n".join(kept) + "\n", encoding="utf-8")
        print(f"{name}: {len(kept)} words")


if __name__ == "__main__":
    main()
