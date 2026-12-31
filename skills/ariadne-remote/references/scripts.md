# Python scripts on a Linux node

Use the exact node ID or claimed alias selected from `ariadne_nodes` as
`target`. These examples need Python 3. The file example also needs
`file-transfer.v1`.

In this JavaScript pseudocode, `call(name, input)` invokes the named MCP tool
and returns its structured content. Throw on a tool error, `ok: false`, timeout
or truncated output. Keep the exit code, stderr and error message for diagnosis.

## Short source

Pass source and data as separate arguments. Python receives the literal quotes,
spaces and dollar sign even if the source spans multiple lines.

```js
const arg = `тест "A B" 'C' $HOME`;
const source = `import sys
print(sys.argv[1])`;
const result = await call("ariadne_exec", {
  target, argv: ["python3", "-c", source, arg]
});
```

Expect `result.stdout` to equal `arg + "\n"`.

## Local script and binary result

For example, save this as `sample.py` on the MCP host. It writes the UTF-8 bytes
of the same argument followed by a zero byte.

```python
import sys
from pathlib import Path

if not sys.argv[1]:
    sys.exit("empty argument")
Path("result.bin").write_bytes(sys.argv[1].encode("utf-8") + b"\x00")
```

Set `scriptPath` to the absolute local script path and `outputPath` to a new
local file path. Reuse `arg` above. Download files (including images) before
cleanup and keep binary data out of stdout.

```js
const exec = (argv, cwd) => call("ariadne_exec", {target, argv, cwd});
const created = await exec(["mktemp", "-d", "/tmp/ariadne.XXXXXXXXXX"]);
const dir = created.stdout.trimEnd();
if (!/^\/tmp\/ariadne\.[A-Za-z0-9]{10}$/.test(dir)) throw Error("unexpected path");
try {
  await call("ariadne_file_upload", {
    target, local_path: scriptPath, remote_path: dir + "/sample.py"
  });
  await exec(["python3", "sample.py", arg], dir);
  const file = await call("ariadne_file_download", {
    target, remote_path: dir + "/result.bin", local_path: outputPath
  });
  // Compare file.size and file.sha256 with the expected bytes.
} finally {
  await exec(["rm", "-f", "--", "sample.py", "result.bin"], dir);
  await exec(["rmdir", "--", dir]);
}
```

With an empty argument expect exit code 1 and `empty argument` on stderr.
Skip the download on failure. If cleanup also fails, report both errors and
the remaining path. Inspect unexpected files before removing anything else.
