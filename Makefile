vault: vault.cpp
	g++ -std=c++17 -Wall -Wextra -O2 vault.cpp -lsqlite3 -lcrypto -o vault
test: vault
	python3 test.py
