# Recorded OPC UA sessions

Each file is the client's half of one TCP connection, in hex: every byte a real
OPC UA client sent to a real server, recorded on a loopback address between the
two halves of the open-source `asyncua` 3.0.1 stack (Python). The certificates
were made for the recording and are used nowhere else.

| File | SecurityPolicy | MessageSecurityMode | What the client did |
|---|---|---|---|
| `none.hex` | None | None | opened a session, read, wrote, browsed, subscribed |
| `none-endpoints-only.hex` | None | None | asked for the server's endpoints and left |
| `sign.hex` | Basic256Sha256 | Sign | as `none.hex` |
| `sign-and-encrypt.hex` | Basic256Sha256 | SignAndEncrypt | as `none.hex` |
