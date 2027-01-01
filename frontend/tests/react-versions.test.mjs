import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import * as ReactDOM from "react-dom";

test("React and its DOM renderer resolve to the exact same version", () => {
  assert.equal(React.version, ReactDOM.version);
});
