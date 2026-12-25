Fixed

- The MCP bridge remembers a notebook's key generation only once it has opened a key for it. A number the server merely reported could close the notebook to the bridge for good; now the next report replaces it. When the server names a newer generation, the bridge writes nothing more with its present key until it receives the next one, as browsers do. A server that goes back behind a key the bridge has is still refused. Existing `trust.json` files are converted when the bridge starts.
