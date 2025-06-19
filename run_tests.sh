#!/bin/bash

for file in test/*.sab; do
  [ -e "$file" ] || continue  # skip if no .txt files found
  echo "$file"
  ./sabf "$file"
done