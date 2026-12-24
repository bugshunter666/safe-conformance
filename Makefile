.PHONY: test

test:
	python3 -m pip install --quiet -r requirements.txt
	python3 -m unittest discover -s tests -v
