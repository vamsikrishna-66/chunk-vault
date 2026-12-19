#include <array>
#include <fstream>
#include <iostream>
#include <openssl/sha.h>
#include <sqlite3.h>
#include <stdexcept>
#include <string>
#include <unistd.h>
using namespace std;
sqlite3 *db;
void check(int rc) {
  if (rc != SQLITE_OK)
    throw runtime_error(sqlite3_errmsg(db));
}
void sql(const char *s) {
  check(sqlite3_exec(db, s, nullptr, nullptr, nullptr));
}
struct Query {
  sqlite3_stmt *st = nullptr;
  Query(const char *s) { check(sqlite3_prepare_v2(db, s, -1, &st, nullptr)); }
  ~Query() { sqlite3_finalize(st); }
  void bind(int n, const string &v) {
    check(sqlite3_bind_blob(st, n, v.data(), v.size(), SQLITE_TRANSIENT));
  }
  bool step() {
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE)
      return false;
    if (rc != SQLITE_ROW)
      check(rc);
    return true;
  }
  string get(int i) {
    return string((const char *)sqlite3_column_blob(st, i),
                  sqlite3_column_bytes(st, i));
  }
  long long number(int i) { return sqlite3_column_int64(st, i); }
};
string fingerprint(const string &data) {
  unsigned char out[SHA256_DIGEST_LENGTH];
  SHA256((const unsigned char *)data.data(), data.size(), out);
  return string((char *)out, sizeof(out));
}
void append(const string &name, int seq, const string &data) {
  string id = fingerprint(data);
  Query block("INSERT INTO chunks VALUES(?,?,1) ON CONFLICT(id) DO UPDATE SET "
              "refs=refs+1 WHERE data=excluded.data");
  block.bind(1, id);
  block.bind(2, data);
  block.step();
  if (!sqlite3_changes(db))
    throw runtime_error("chunk content conflict");
  Query part("INSERT INTO parts VALUES(?,?,?)");
  part.bind(1, name);
  check(sqlite3_bind_int(part.st, 2, seq));
  part.bind(3, id);
  part.step();
}
void save(const string &name, const string &path) {
  ifstream in(path, ios::binary);
  if (!in)
    throw runtime_error("cannot open input");
  Query create("INSERT INTO files VALUES(?,0,0)");
  create.bind(1, name);
  create.step();
  array<uint64_t, 256> gear{};
  uint64_t seed = 17;
  for (auto &v : gear) {
    seed = seed * 6364136223846793005ULL + 1;
    v = seed ^ (seed >> 31);
  }
  string buf;
  uint64_t rolling = 0;
  int seq = 0;
  long long bytes = 0;
  char c;
  while (in.get(c)) {
    buf += c;
    bytes++;
    rolling = (rolling << 1) + gear[(unsigned char)c];
    if (buf.size() >= 32768 || (buf.size() >= 2048 && !(rolling & 8191))) {
      append(name, seq++, buf);
      buf.clear();
      rolling = 0;
    }
  }
  if (!in.eof() || in.bad())
    throw runtime_error("read failed");
  if (!buf.empty())
    append(name, seq++, buf);
  Query finish("UPDATE files SET size=?,count=? WHERE name=?");
  check(sqlite3_bind_int64(finish.st, 1, bytes));
  check(sqlite3_bind_int(finish.st, 2, seq));
  finish.bind(3, name);
  finish.step();
}
void removeFile(const string &name) {
  Query drop("DELETE FROM files WHERE name=?");
  drop.bind(1, name);
  drop.step();
  if (!sqlite3_changes(db))
    throw runtime_error("unknown backup");
  sql("DELETE FROM chunks WHERE refs=0");
}
void restore(const string &name, const string &path) {
  Query meta("SELECT size,count FROM files WHERE name=?");
  meta.bind(1, name);
  if (!meta.step())
    throw runtime_error("unknown backup");
  Query read("SELECT seq,id,data FROM parts JOIN chunks USING(id) WHERE name=? "
             "ORDER BY seq");
  read.bind(1, name);
  string tmp = path + ".tmp.XXXXXX";
  int fd = mkstemp(tmp.data());
  if (fd < 0)
    throw runtime_error("cannot create temporary file");
  try {
    long long bytes = 0;
    int seq = 0;
    while (read.step()) {
      auto data = read.get(2);
      if (read.number(0) != seq++ || fingerprint(data) != read.get(1))
        throw runtime_error("damaged chunk");
      if (write(fd, data.data(), data.size()) != (ssize_t)data.size())
        throw runtime_error("short write");
      bytes += data.size();
    }
    if (bytes != meta.number(0) || seq != meta.number(1))
      throw runtime_error("incomplete manifest");
    if (fsync(fd))
      throw runtime_error("sync failed");
    if (link(tmp.c_str(), path.c_str()))
      throw runtime_error("cannot create output (already exists?)");
  } catch (...) {
    close(fd);
    unlink(tmp.c_str());
    throw;
  }
  close(fd);
  unlink(tmp.c_str());
}
int main(int argc, char **argv) {
  try {
    if (argc < 3)
      throw runtime_error(
          "usage: vault DB put|get NAME PATH / drop NAME / stats / compact");
    check(sqlite3_open(argv[1], &db));
    sqlite3_busy_timeout(db, 5000);
    sql("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;"
        "CREATE TABLE IF NOT EXISTS files(name BLOB PRIMARY KEY,size "
        "INTEGER,count INTEGER);"
        "CREATE TABLE IF NOT EXISTS chunks(id BLOB PRIMARY KEY,data BLOB,refs "
        "INTEGER CHECK(refs>=0));"
        "CREATE TABLE IF NOT EXISTS parts(name BLOB REFERENCES files ON DELETE "
        "CASCADE,seq INTEGER,id BLOB REFERENCES chunks,PRIMARY KEY(name,seq));"
        "CREATE TRIGGER IF NOT EXISTS release AFTER DELETE ON parts BEGIN "
        "UPDATE chunks SET refs=refs-1 WHERE id=old.id; END;");
    string op = argv[2];
    if (op == "compact" && argc == 3)
      sql("VACUUM");
    else {
      sql(op == "get" || op == "stats" ? "BEGIN" : "BEGIN IMMEDIATE");
      if (op == "put" && argc == 5)
        save(argv[3], argv[4]);
      else if (op == "get" && argc == 5)
        restore(argv[3], argv[4]);
      else if (op == "drop" && argc == 4)
        removeFile(argv[3]);
      else if (op == "stats" && argc == 3) {
        Query q("SELECT "
                "count(*),sum(refs),sum(length(data)),sum(refs*length(data)) "
                "FROM chunks");
        q.step();
        cout << "chunks " << q.number(0) << " references " << q.number(1)
             << " stored " << q.number(2) << " logical " << q.number(3) << endl;
      } else
        throw runtime_error("invalid command or arguments");
#ifdef FAULT_TEST
      if (getenv("CRASH_BEFORE_COMMIT"))
        _exit(77);
#endif
      sql("COMMIT");
    }
    sqlite3_close(db);
    return 0;
  } catch (const exception &e) {
    cerr << e.what() << endl;
    if (db)
      sqlite3_close(db);
    return 1;
  }
}
