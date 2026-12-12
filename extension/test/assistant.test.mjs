import assert from "node:assert/strict";
import test from "node:test";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

test("clearing, retrying, changing context and changing provider isolate assistant replies", async () => {
  const built = await build({
    entryPoints: [fileURLToPath(new URL("../src/aiController.ts", import.meta.url))],
    write: false, bundle: true, platform: "node", format: "cjs", external: ["vscode"],
  });
  const originals = { fetch: globalThis.fetch };
  const settings = { mode: "cloud", cloudEndpoint: "https://mock-assistant.invalid", cloudModel: "fixture" };
  let approvals = 0;
  const vscode = { workspace: {
    isTrusted: true,
    getConfiguration: () => ({ inspect: (key) => ({ globalValue: settings[key.slice(3)] }) }),
  }, window: { showWarningMessage: async () => { approvals += 1; return "Allow once"; } } };
  const require = createRequire(import.meta.url);
  const module = { exports: {} };
  new Function("require", "module", "exports", built.outputFiles[0].text)(
    (name) => name === "vscode" ? vscode : require(name), module, module.exports);
  const ai = new module.exports.AiController({ get: async () => "private-fixture-key" }, () => undefined, () => []);
  ai.resetSettings();

  const response = () => new Response(JSON.stringify({ choices: [{ message: {
    content: JSON.stringify({ sections: [{ kind: "answer", text: "Use bound values.", references: [] }], proposal: null }),
  } }] }));
  const requests = [];
  const waitForRequest = () => {
    const reached = Promise.withResolvers();
    const release = Promise.withResolvers();
    globalThis.fetch = async (url, init) => {
      assert.equal(url, "https://mock-assistant.invalid/v1/chat/completions");
      requests.push(JSON.parse(JSON.parse(init.body).messages[1].content));
      reached.resolve();
      await release.promise;
      return response();
    };
    return { reached: reached.promise, send: release.resolve };
  };
  try {
    const first = waitForRequest();
    const inFlight = ai.askConversation("What are bound SQL parameters?", () => undefined);
    await first.reached;
    ai.newConversation(true);
    first.send();
    await inFlight;
    assert.deepEqual(ai.state().assistant.turns, []);
    assert.equal(ai.state().busy, false);
    assert.equal(ai.state().projectResult, null);

    const second = waitForRequest();
    const starting = ai.askConversation("Should values be separate?", () => undefined);
    await second.reached;
    ai.cancel();
    second.send();
    await starting;
    assert.equal(ai.state().assistant.turns.at(-1).answer, null);
    assert.match(ai.state().assistant.status, /cancelled/);

    const retry = waitForRequest();
    const retrying = ai.askConversation(null, () => undefined);
    await retry.reached;
    retry.send();
    await retrying;
    assert.equal(ai.state().assistant.turns.length, 1);
    assert.equal(ai.state().assistant.turns[0].answer.source, "cloud");

    const follow = waitForRequest();
    const following = ai.askConversation("What about names?", () => undefined);
    await follow.reached;
    assert.equal(requests.at(-1).previous[0].question, "Should values be separate?");
    ai.setAssistantContext("selection", "Other context", "execute ( <value> )");
    follow.send();
    await following;
    assert.equal(ai.state().assistant.context, "selection");
    assert.deepEqual(ai.state().assistant.turns, []);

    const providerChange = waitForRequest();
    const previousProvider = ai.askConversation("Review the selected syntax.", () => undefined);
    await providerChange.reached;
    settings.mode = "off";
    ai.resetSettings();
    providerChange.send();
    await previousProvider;
    assert.equal(ai.state().assistant.context, "general");
    assert.deepEqual(ai.state().assistant.turns, []);
    assert.equal(approvals, 5);
    assert.ok(requests.every((request) => !JSON.stringify(request).includes("private-fixture-key")));
  } finally {
    ai.dispose();
    globalThis.fetch = originals.fetch;
  }
});
