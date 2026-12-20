import { test } from "node:test";
import assert from "node:assert/strict";
import { fixture } from "./dialog-fixture.mjs";

test("unread follows each participant's incoming direction and monotonic mark", (t) => {
  const { db, seed, call } = fixture();
  t.after(() => db.close());
  const unread = (owner) => call("list", {}, owner).threads[0].unread;
  seed(100);
  assert.equal(unread("a"), false);
  assert.equal(unread("b"), true);
  call("mark", { seq: 100 }, "b");
  call("mark", { seq: 1 }, "b");
  seed(1, 0);
  assert.equal(unread("a"), true);
  assert.equal(unread("b"), false);
  call("mark", { seq: 101 });
  assert.equal(unread("a"), false);
});
test("only CLI records after host_seen count as unread in a self chat", (t) => {
  const { db, seed, call } = fixture(true);
  t.after(() => db.close());
  seed(1, 0);
  seed(1, 1);
  assert.equal(call("list").threads[0].unread, false);
  for (const side of [0, 1]) {
    seed(1, side, "cli");
    assert.equal(call("list").threads[0].unread, true);
    call("mark", { seq: 3 + side });
    assert.equal(call("list").threads[0].unread, false);
  }
});

test("history pages remain chronological and grant checks stay live across reads", (t) => {
  const { db, seed, call } = fixture();
  t.after(() => db.close());
  seed(101);
  const page = (bounds, first, last, more) => {
    const result = call("read", bounds);
    assert.equal(result.more, more);
    assert.deepEqual(
      result.messages.map((m) => m.seq),
      Array.from({ length: last - first + 1 }, (_, i) => first + i),
    );
  };
  page({}, 52, 101, true);
  page({ before: 52 }, 2, 51, true);
  page({ before: 2 }, 1, 1, false);
  page({ after: 0 }, 1, 50, true);
  page({ after: 50 }, 51, 100, true);
  page({ after: 51 }, 52, 101, false);
  page({ after: 101 }, 102, 101, false);
  seed(1);
  page({ after: 101 }, 102, 102, false);
  assert.throws(() => call("read", {}, "outsider"));
  call("end");
  call("forget");
  assert.throws(() => call("read"));
  assert.equal(call("read", {}, "b").messages.length, 50);
});
