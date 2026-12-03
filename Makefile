PYTHON ?= python3
ARCH ?= x86_64
OUT ?= dist

.PHONY: package apk app test
package:
	$(PYTHON) scripts/package.py --arch "$(ARCH)" --out "$(OUT)"

apk: package
	$(PYTHON) scripts/package-apk.py "$(ARCH)" "$(OUT)"

app:
	$(PYTHON) scripts/package.py --out "$(OUT)"

test:
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py'
