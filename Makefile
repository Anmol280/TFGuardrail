.PHONY: test scan-secure scan-vulnerable

test:
	python -m unittest discover -s tests -v

scan-secure:
	python -m cloudguard scan fixtures/secure-plan.json

scan-vulnerable:
	python -m cloudguard scan fixtures/vulnerable-plan.json
