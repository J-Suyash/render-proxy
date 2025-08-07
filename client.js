// client.js
// A Bun-based local proxy that forwards HTTP or SOCKS5 traffic over WebSocket
// to the Render-deployed TCP bridge (server.js).
//
// Usage examples:
//   bun client.js http  your-service.onrender.com -p 8080 -a "Bearer <TOKEN>" -v
//   bun client.js socks your-service.onrender.com -p 1080 -a "<TOKEN>" -v
//
// Notes:
// - The Render server expects headers: Authorization, X-Proxy-Target: "<host>:<port>".
// - For HTTP mode, the client extracts the target from the inbound HTTP request headers.
// - For SOCKS5 mode, the client performs the minimal SOCKS5 handshake and then tunnels raw bytes.
// - Requires Bun (https://bun.sh)

const parseTarget = (data) => {
  try {
    return String(data)
      .toLowerCase()
      .split('\n')
      .filter((l) => l.startsWith('host: '))
      .pop()
      .split(': ')
      .pop()
      .trim();
  } catch (e) {
    // ignore
  }
  return '';
};

const proxyConnect = (target, socket, options) => {
  if (options.verbose)
    console.log(`[+] Proxying connection to ${target} via ${options.worker}`);

  // Construct ws URL (Render provides TLS, so always wss)
  const wsUrl = `wss://${options.worker}`;

  // Build headers
  const headers = {
    'X-Proxy-Target': target,
  };
  if (options.authorization) headers['Authorization'] = options.authorization;

  const ws = new WebSocket(wsUrl, { headers });

  ws.onopen = () => {
    // Inform the local client that the tunnel is up.
    if (options.type === 'HTTP') {
      // Act like a simple HTTP 200 so the client proceeds to send body/next requests.
      socket.write('HTTP/1.1 200 OK\r\n\r\n');
    } else {
      // SOCKS5 success response
      socket.write(
        Buffer.from([0x05, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x00])
      );
    }
  };

  ws.onerror = () => {
    try {
      socket.shutdown();
    } catch {}
  };

  ws.onclose = (e) => {
    if (e.reason === 'Expected 101 status code') {
      if (options.type === 'HTTP') {
        socket.write('HTTP/1.1 500 Internal Server Error\r\n\r\n');
      } else {
        socket.write(
          Buffer.from([0x05, 0x05, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x00])
        );
      }
      if (options.verbose) console.log('[!] Worker connection failed!');
    }
    try {
      socket.shutdown();
    } catch {}
  };

  ws.onmessage = (e) => {
    // e.data can be ArrayBuffer or string
    const data = e.data instanceof ArrayBuffer ? new Uint8Array(e.data) : e.data;
    try {
      socket.write(data);
    } catch {}
  };

  return ws;
};

const httpServer = (options) =>
  Bun.listen({
    port: options.port || 8080,
    hostname: '0.0.0.0',
    socket: {
      async data(socket, data) {
        if (!socket.proxy) {
          const hostHeader = parseTarget(data);
          if (!hostHeader) {
            if (options.verbose) console.log('[!] Missing Host header');
            try { socket.end(); } catch {}
            return;
          }

          // hostHeader may include port, otherwise default to 80
          let target = hostHeader;
          if (!/:\d+$/.test(target)) target = `${target}:80`;

          socket.proxy = proxyConnect(target, socket, options);
        } else {
          // Forward raw bytes once tunnel is set
          try {
            socket.proxy.send(data);
          } catch {}
        }
      },
    },
  });

const socks5Server = (options) =>
  Bun.listen({
    port: options.port || 1080,
    hostname: '0.0.0.0',
    socket: {
      async open(socket) {
        socket.step = 0;
      },
      async data(socket, data) {
        if (socket.proxy) {
          try {
            socket.proxy.send(data);
          } catch {}
          return;
        }

        switch (socket.step) {
          case 0: {
            // Method selection
            if (data[0] !== 0x05) {
              if (options.verbose) console.log('[!] SOCKS version mismatch');
              try { socket.shutdown(); } catch {}
              return;
            }

            // Ensure NO AUTH (0x00) is offered
            if (!data.slice(2).includes(0x00)) {
              if (options.verbose) console.log('[!] SOCKS client requires auth (unsupported)');
              try { socket.shutdown(); } catch {}
              return;
            }

            // Reply: no auth
            socket.write(Buffer.from([0x05, 0x00]));
            socket.step = 1;
            break;
          }

          case 1: {
            // Connect request
            if (data[0] !== 0x05 || data[2] !== 0x00) {
              if (options.verbose) console.log('[!] SOCKS request header mismatch');
              try { socket.shutdown(); } catch {}
              return;
            }

            if (data[1] !== 0x01) {
              // only CONNECT supported
              if (options.verbose) console.log('[!] Only CONNECT supported');
              socket.write(
                Buffer.from([0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
              );
              try { socket.shutdown(); } catch {}
              return;
            }

            let targetHost = '';
            const atyp = data[3];

            if (atyp === 0x01) {
              // IPv4
              targetHost = data.slice(4, 8).map((n) => n.toString()).join('.');
            } else if (atyp === 0x03) {
              // Domain
              const len = data[4];
              targetHost = String(Buffer.from(data.slice(5, 5 + len)));
            } else if (atyp === 0x04) {
              // IPv6 (hex pairs)
              const ipv6 = Array.from(data.slice(4, 20)).map((b) =>
                b.toString(16).padStart(2, '0')
              );
              for (let i = 0; i < ipv6.length; i += 2) {
                if (i !== 0) targetHost += ':';
                targetHost += ipv6.slice(i, i + 2).join('');
              }
              // compress simple zeros for readability; final target will be bracketed
              targetHost = targetHost.replaceAll(':00', ':').replaceAll(':00', ':');
              targetHost = `[${targetHost.replaceAll(':::', ':')}]`;
            } else {
              if (options.verbose) console.log('[!] Unsupported ATYP');
              try { socket.shutdown(); } catch {}
              return;
            }

            const port = data.at(-1) + data.at(-2) * 256;
            const target = `${targetHost}:${port}`;

            socket.proxy = proxyConnect(target, socket, options);
            // From here on, bytes are forwarded in onmessage/data handlers
            break;
          }
        }
      },
    },
  });

const parseOptions = (argv) => {
  if (argv.length < 2) {
    return { help: true };
  }

  const options = {};

  for (let i = 0; i < argv.length; i++) {
    switch (argv[i]) {
      case '-h':
      case '--help':
        return { help: true };
      case '-v':
      case '--verbose':
        options.verbose = true;
        break;
      case '-p':
      case '--port':
        options.port = parseInt(argv[++i], 10);
        break;
      case '-a':
      case '--auth':
        options.authorization = argv[++i];
        break;
      case 'socks':
        options.type = 'SOCKS5';
        options.server = socks5Server;
        break;
      case 'http':
        options.type = 'HTTP';
        options.server = httpServer;
        break;
      default:
        // worker domain like "your-service.onrender.com"
        if (/^[\w\-]+(\.[\w\-]+)+$/.test(argv[i])) {
          options.worker = argv[i];
        } else {
          console.log(`Invalid option: ${argv[i]}`);
          return null;
        }
        break;
    }
  }
  return options;
};

function main() {
  const options = parseOptions(Bun.argv.slice(2));
  if (!options) return -1;

  if (options.help || !options.server || !options.worker) {
    console.log(`${import.meta.file} - Proxy requests through Render WebSocket TCP bridge`);
    console.log(`Usage: bun ${import.meta.file} [options] <socks|http> <render-service-domain>`);
    console.log('');
    console.log('Options:');
    console.log('');
    console.log('-h, --help         Show this help message and exit');
    console.log('-p, --port         Port to listen on (defaults: 1080 for socks, 8080 for http)');
    console.log('-a, --auth         Authorization header (token or "Bearer <token>")');
    console.log('-v, --verbose      Enable verbose mode');
    console.log('');
    console.log(`Example: bun ${import.meta.file} -v -a "Bearer secret" socks your-service.onrender.com`);
    console.log('');
    return 0;
  }

  if (!options.port) {
    options.port = options.type === 'HTTP' ? 8080 : 1080;
  }

  const server = options.server(options);
  console.log(`[+] ${options.type} proxy server listening on ${server.hostname}:${server.port}`);
  return 0;
}

if (import.meta.main) {
  main();
}
