.PHONY: test native

test:
	python -m pytest -q

native:
	mkdir -p .native
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 native/proc_summary.c -o .native/proc_summary
	./.native/proc_summary
