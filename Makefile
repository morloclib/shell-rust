all:
	cd test && morloc make -o test main.loc
	test/test

clean:
	rm -rf test/test pools/
