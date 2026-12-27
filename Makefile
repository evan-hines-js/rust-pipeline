.PHONY: test

# Standard library Python 3.9, git and a POSIX shell; no network. One test
# compares the signing config with a stock cosign's, where one is on PATH.
test:
	python3 -B -m unittest discover -s tests
