var net = require('net');
var http = require('http');
var https = require('https');
var tls = require('tls');
var util = require('util');
var EventEmitter = require('events').EventEmitter;

var VER = 0x05;
var AUTH_NONE = 0x00;
var AUTH_USERPASS = 0x02;
var AUTH_NO_ACCEPT = 0xff;
var USERPASS_VER = 0x01;
var CMD_CONNECT = 0x01;
var ATYP_IPV4 = 0x01;
var ATYP_DOMAIN = 0x03;
var ATYP_IPV6 = 0x04;

var SRV_GREETING = 0;
var SRV_AUTH_USERPASS = 1;
var SRV_REQUEST = 2;

var CLI_METHOD = 0;
var CLI_AUTH_REPLY = 1;
var CLI_REPLY = 2;

var HANDSHAKE_TIMEOUT = 30000;
var FAIL_CLOSE_TIMEOUT = 5000;
var MAX_EARLY_DATA = 256 * 1024;
var kHandshake = Symbol('socksHandshake');

var BUF_AUTH_OK = Buffer.from([VER, AUTH_NONE]);
var BUF_AUTH_USERPASS = Buffer.from([VER, AUTH_USERPASS]);
var BUF_AUTH_NO_ACCEPT = Buffer.from([VER, AUTH_NO_ACCEPT]);
var BUF_USERPASS_OK = Buffer.from([USERPASS_VER, 0x00]);
var BUF_USERPASS_FAIL = Buffer.from([USERPASS_VER, 0x01]);
var BUF_REP_SUCCESS = Buffer.from([VER, 0x00, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0]);
var BUF_REP_DISALLOW = Buffer.from([VER, 0x02, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0]);
var BUF_REP_CMDUNSUPP = Buffer.from([VER, 0x07, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0]);
var BUF_REP_ATYPUNSUPP = Buffer.from([VER, 0x08, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0]);

var REPLY_ERRORS = {
  1: ['general SOCKS server failure', 'EGENFAIL'],
  2: ['connection not allowed by ruleset', 'EACCES'],
  3: ['network is unreachable', 'ENETUNREACH'],
  4: ['host is unreachable', 'EHOSTUNREACH'],
  5: ['connection refused', 'ECONNREFUSED'],
  6: ['ttl expired', 'ETTLEXPIRED'],
  7: ['command not supported', 'ECMDNOSUPPORT'],
  8: ['address type not supported', 'EATYPNOSUPPORT']
};

function noop() {}

function makeError(msg, code) {
  var err = new Error(msg);
  if (code) {
    err.code = code;
  }
  return err;
}

function formatIPv6(buf, offset) {
  var parts = [];
  for (var i = 0; i < 16; i += 2) {
    parts.push(buf.readUInt16BE(offset + i).toString(16));
  }
  return parts.join(':');
}

function parseIPv6Groups(groups) {
  var out = [];
  for (var i = 0; i < groups.length; i++) {
    var g = groups[i];
    if (g.indexOf('.') !== -1) {
      var v4 = g.split('.');
      out.push(((+v4[0] & 0xff) << 8) | (+v4[1] & 0xff));
      out.push(((+v4[2] & 0xff) << 8) | (+v4[3] & 0xff));
    } else {
      out.push(parseInt(g, 16) || 0);
    }
  }
  return out;
}

function ipv6ToBytes(ip) {
  var zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) {
    ip = ip.substring(0, zoneIdx);
  }
  var sides = ip.split('::');
  var left = sides[0] ? parseIPv6Groups(sides[0].split(':')) : [];
  var right = sides.length > 1 && sides[1] ? parseIPv6Groups(sides[1].split(':')) : [];
  var missing = 8 - left.length - right.length;
  var buf = Buffer.alloc(16);
  var pos = 0;
  var i;
  for (i = 0; i < left.length; i++, pos += 2) {
    buf.writeUInt16BE(left[i], pos);
  }
  pos += missing * 2;
  for (i = 0; i < right.length; i++, pos += 2) {
    buf.writeUInt16BE(right[i], pos);
  }
  return buf;
}

// Returns 0 if more bytes are needed, -1 if ATYP/length is invalid, or exact packet byte length.
function getAddrPacketLen(buf, allowEmptyDomain) {
  if (buf.length < 4) {
    return 0;
  }
  var atyp = buf[3];
  if (atyp === ATYP_IPV4) {
    return 10;
  }
  if (atyp === ATYP_IPV6) {
    return 22;
  }
  if (atyp === ATYP_DOMAIN) {
    if (buf.length < 5) {
      return 0;
    }
    if (!allowEmptyDomain && buf[4] === 0) {
      return -1;
    }
    return 7 + buf[4];
  }
  return -1;
}

function isValidPort(port) {
  return Number.isInteger(port) && port > 0 && port <= 65535;
}

function buildConnectRequest(host, port) {
  host = String(host || '');
  if (host[0] === '[' && host[host.length - 1] === ']') {
    host = host.slice(1, -1);
  }
  var ipType = net.isIP(host);
  var atyp;
  var addr;
  if (ipType === 4) {
    atyp = ATYP_IPV4;
    addr = Buffer.from(host.split('.').map(Number));
  } else if (ipType === 6) {
    atyp = ATYP_IPV6;
    addr = ipv6ToBytes(host);
  } else {
    atyp = ATYP_DOMAIN;
    addr = Buffer.from(host, 'utf8');
    if (!addr.length || addr.length > 255) {
      return null;
    }
  }
  var offset = atyp === ATYP_DOMAIN ? 5 : 4;
  var req = Buffer.alloc(offset + addr.length + 2);
  req[0] = VER;
  req[1] = CMD_CONNECT;
  req[3] = atyp;
  if (atyp === ATYP_DOMAIN) {
    req[4] = addr.length;
  }
  addr.copy(req, offset);
  req.writeUInt16BE(port, offset + addr.length);
  return req;
}

function authNone() {
  return { method: AUTH_NONE };
}

function authUserPassword(userOrCheck, pass) {
  if (typeof userOrCheck === 'function') {
    return { method: AUTH_USERPASS, check: userOrCheck };
  }
  return {
    method: AUTH_USERPASS,
    username: String(userOrCheck || ''),
    password: String(pass || '')
  };
}

function failServerSocket(socket, reply) {
  socket.removeAllListeners('readable');
  socket.removeAllListeners('timeout');
  socket.setTimeout(0);
  if (socket.destroyed) {
    return;
  }
  if (reply && socket.writable && !socket.writableEnded) {
    socket.setTimeout(FAIL_CLOSE_TIMEOUT);
    socket.once('timeout', function () {
      socket.destroy();
    });
    socket.once('finish', function () {
      socket.destroy();
    });
    socket.end(reply);
  } else {
    socket.destroy();
  }
}

function createServer(onRequest) {
  var registeredAuths = [];
  var server = net.createServer(function (socket) {
    var state = SRV_GREETING;
    var buf = null;
    var selectedAuth = null;
    var authing = false;
    var done = false;
    var onTimeout = function () {
      socket.destroy();
    };
    socket.on('error', noop);
    socket.setTimeout(HANDSHAKE_TIMEOUT);
    socket.once('timeout', onTimeout);
    socket.once('close', function () {
      done = true;
      buf = null;
    });

    var cleanupHandshake = function () {
      socket.removeListener('timeout', onTimeout);
      socket.setTimeout(0);
    };

    var abort = function (reply) {
      done = true;
      buf = null;
      failServerSocket(socket, reply);
    };

    var processBuffer = function () {
      while (!done && !authing && buf && buf.length > 0) {
        if (state === SRV_GREETING) {
          if (buf[0] !== VER) {
            return abort();
          }
          if (buf.length < 2) {
            return;
          }
          var nmethods = buf[1];
          if (nmethods === 0) {
            return abort();
          }
          var greetLen = 2 + nmethods;
          if (buf.length < greetLen) {
            return;
          }
          var auths = registeredAuths.length ? registeredAuths : [authNone()];
          selectedAuth = null;
          for (var a = 0; a < auths.length && !selectedAuth; a++) {
            for (var m = 2; m < greetLen; m++) {
              if (buf[m] === auths[a].method) {
                selectedAuth = auths[a];
                break;
              }
            }
          }
          if (!selectedAuth) {
            return abort(BUF_AUTH_NO_ACCEPT);
          }
          buf = buf.length > greetLen ? buf.slice(greetLen) : null;
          if (selectedAuth.method === AUTH_USERPASS) {
            socket.write(BUF_AUTH_USERPASS);
            state = SRV_AUTH_USERPASS;
          } else {
            socket.write(BUF_AUTH_OK);
            state = SRV_REQUEST;
          }
          continue;
        }

        if (state === SRV_AUTH_USERPASS) {
          if (buf[0] !== USERPASS_VER || typeof selectedAuth.check !== 'function') {
            return abort();
          }
          if (buf.length < 2) {
            return;
          }
          var ulen = buf[1];
          if (buf.length < 3 + ulen) {
            return;
          }
          var plen = buf[2 + ulen];
          var authLen = 3 + ulen + plen;
          if (buf.length < authLen) {
            return;
          }
          var username = buf.toString('utf8', 2, 2 + ulen);
          var password = buf.toString('utf8', 3 + ulen, authLen);
          buf = buf.length > authLen ? buf.slice(authLen) : null;
          authing = true;
          var authDone = false;
          selectedAuth.check(username, password, function (ok) {
            if (authDone || done || socket.destroyed) {
              return;
            }
            authDone = true;
            authing = false;
            if (ok !== true) {
              return abort(BUF_USERPASS_FAIL);
            }
            socket.write(BUF_USERPASS_OK);
            state = SRV_REQUEST;
            onReadable();
          });
          return;
        }

        if (buf[0] !== VER) {
          return abort();
        }
        if (buf.length < 2) {
          return;
        }
        if (buf[1] !== CMD_CONNECT) {
          return abort(BUF_REP_CMDUNSUPP);
        }
        var reqLen = getAddrPacketLen(buf, false);
        if (reqLen === 0) {
          return;
        }
        if (reqLen < 0) {
          return abort(BUF_REP_ATYPUNSUPP);
        }
        if (buf.length < reqLen) {
          return;
        }

        var atyp = buf[3];
        var dstAddr = atyp === ATYP_IPV4
          ? buf[4] + '.' + buf[5] + '.' + buf[6] + '.' + buf[7]
          : atyp === ATYP_IPV6
            ? formatIPv6(buf, 4)
            : buf.toString('utf8', 5, 5 + buf[4]);
        var dstPort = buf.readUInt16BE(reqLen - 2);
        if (!dstPort) {
          return abort(BUF_REP_DISALLOW);
        }
        var extra = buf.length > reqLen ? buf.slice(reqLen) : null;
        buf = null;
        done = true;

        socket.removeListener('readable', onReadable);
        // Unread bytes delay 'end', so keep reading while CONNECT is pending.
        // Bound speculative data until the destination is ready.
        var pending = extra ? [extra] : [];
        var pendingSize = extra ? extra.length : 0;
        var readPending = function () {
          var chunk;
          while ((chunk = socket.read()) !== null) {
            pendingSize += chunk.length;
            if (pendingSize > MAX_EARLY_DATA) {
              return socket.destroy();
            }
            pending.push(chunk);
          }
        };
        socket.on('readable', readPending);

        var info = {
          cmd: 'connect',
          srcAddr: socket.remoteAddress,
          srcPort: socket.remotePort,
          dstAddr: dstAddr,
          dstPort: dstPort
        };
        var handled = false;
        var accept = function () {
          if (handled) {
            return;
          }
          handled = true;
          socket.removeListener('readable', readPending);
          cleanupHandshake();
          if (socket.destroyed || socket.readableEnded || !socket.writable) {
            socket.destroy();
            return;
          }
          while (pending.length) {
            socket.unshift(pending.pop());
          }
          socket.write(BUF_REP_SUCCESS);
          return socket;
        };
        var deny = function () {
          if (handled) {
            return;
          }
          handled = true;
          cleanupHandshake();
          failServerSocket(socket, BUF_REP_DISALLOW);
        };
        onRequest(info, accept, deny, socket);
        return;
      }
    };

    var onReadable = function () {
      if (done || authing) {
        return;
      }
      var chunk;
      while (!done && !authing && (chunk = socket.read()) !== null) {
        buf = buf ? Buffer.concat([buf, chunk]) : chunk;
        processBuffer();
      }
      if (!done && !authing && buf && buf.length > 0) {
        processBuffer();
      }
    };

    socket.on('readable', onReadable);
  });

  server.useAuth = function (auth) {
    if (auth) {
      registeredAuths.push(auth);
    }
    return server;
  };
  return server;
}

function connect(options, cb) {
  var emitter = new EventEmitter();
  var proxyHost = (options && options.proxyHost) || '127.0.0.1';
  var proxyPort = options && options.proxyPort != null ? Number(options.proxyPort) : 1080;
  var dstHost = options && (options.host || options.hostname);
  var dstPort = Number(options && options.port);
  var rawAuths = options && Array.isArray(options.auths) && options.auths.length
    ? options.auths
    : [authNone()];

  var authByMethod = {};
  var methods = [];
  for (var i = 0; i < rawAuths.length; i++) {
    var m = rawAuths[i].method;
    if (authByMethod[m] === undefined) {
      authByMethod[m] = rawAuths[i];
      methods.push(m);
    }
  }

  var socket = new net.Socket();
  var state = CLI_METHOD;
  var buf = null;
  var ready = false;
  var failed = false;

  emitter._sock = socket;
  emitter.destroy = function () {
    socket.destroy();
  };

  if (typeof cb === 'function') {
    emitter.once('connect', cb);
  }

  var onTimeout = function () {
    failClient(makeError('SOCKS5 handshake timed out', 'ETIMEDOUT'));
  };

  var failClient = function (err) {
    if (failed || ready) {
      return;
    }
    failed = true;
    buf = null;
    socket.removeListener('readable', onReadable);
    socket.removeListener('timeout', onTimeout);
    socket.setTimeout(0);
    socket.destroy();
    emitter.emit('error', err);
  };

  var sendConnectRequest = function () {
    var req = buildConnectRequest(dstHost, dstPort);
    if (!req) {
      return failClient(makeError('Invalid SOCKS5 destination host: ' + dstHost, 'EINVAL'));
    }
    socket.write(req);
    state = CLI_REPLY;
  };

  var processBuffer = function () {
    while (!failed && !ready && buf && buf.length > 0) {
      if (state === CLI_METHOD) {
        if (buf[0] !== VER) {
          return failClient(makeError('Incompatible SOCKS protocol version: ' + buf[0]));
        }
        if (buf.length < 2) {
          return;
        }
        var method = buf[1];
        buf = buf.length > 2 ? buf.slice(2) : null;
        if (method === AUTH_NO_ACCEPT) {
          return failClient(makeError('No acceptable authentication methods', 'EAUTHNOTSUPPORTED'));
        }
        var auth = authByMethod[method];
        if (!auth) {
          return failClient(makeError('Unexpected authentication method: ' + method, 'EAUTHFAILED'));
        }
        if (method === AUTH_USERPASS) {
          var uBuf = Buffer.from(auth.username, 'utf8');
          var pBuf = Buffer.from(auth.password, 'utf8');
          if (uBuf.length > 255 || pBuf.length > 255) {
            return failClient(makeError('SOCKS5 credentials too long', 'EINVAL'));
          }
          var authBuf = Buffer.alloc(3 + uBuf.length + pBuf.length);
          authBuf[0] = USERPASS_VER;
          authBuf[1] = uBuf.length;
          uBuf.copy(authBuf, 2);
          authBuf[2 + uBuf.length] = pBuf.length;
          pBuf.copy(authBuf, 3 + uBuf.length);
          socket.write(authBuf);
          state = CLI_AUTH_REPLY;
        } else {
          sendConnectRequest();
        }
        continue;
      }

      if (state === CLI_AUTH_REPLY) {
        if (buf.length < 2) {
          return;
        }
        if (buf[0] !== USERPASS_VER || buf[1] !== 0x00) {
          return failClient(makeError('Authentication failed', 'EAUTHFAILED'));
        }
        buf = buf.length > 2 ? buf.slice(2) : null;
        sendConnectRequest();
        continue;
      }

      if (buf[0] !== VER) {
        return failClient(makeError('Incompatible SOCKS protocol version: ' + buf[0]));
      }
      if (buf.length < 2) {
        return;
      }
      var rep = buf[1];
      if (rep !== 0x00) {
        var info = REPLY_ERRORS[rep] || ['unknown error', 'EUNKNOWN'];
        return failClient(makeError(info[0], info[1]));
      }
      var replyLen = getAddrPacketLen(buf, true);
      if (replyLen === 0) {
        return;
      }
      if (replyLen < 0) {
        return failClient(makeError('Invalid reply address type: ' + buf[3]));
      }
      if (buf.length < replyLen) {
        return;
      }

      var extra = buf.length > replyLen ? buf.slice(replyLen) : null;
      buf = null;
      ready = true;
      socket.removeListener('readable', onReadable);
      socket.removeListener('error', failClient);
      socket.removeListener('timeout', onTimeout);
      socket.setTimeout(0);
      if (extra) {
        socket.unshift(extra);
      }
      emitter.emit('connect', socket);
      return;
    }
  };

  var onReadable = function () {
    if (failed || ready) {
      return;
    }
    var chunk;
    while (!failed && !ready && (chunk = socket.read()) !== null) {
      buf = buf ? Buffer.concat([buf, chunk]) : chunk;
      processBuffer();
    }
  };

  socket.once('close', function (hadError) {
    if (!ready && !failed) {
      failClient(makeError('SOCKS5 proxy closed connection during handshake', 'ECONNRESET'));
    }
    emitter.emit('close', hadError || failed);
  });
  if (!isValidPort(proxyPort) || !isValidPort(dstPort)) {
    process.nextTick(function () {
      failClient(makeError('Invalid SOCKS5 proxy or destination port', 'EINVAL'));
    });
    return emitter;
  }
  socket.setTimeout(HANDSHAKE_TIMEOUT);
  socket.once('timeout', onTimeout);
  socket.on('error', failClient);
  socket.once('connect', function () {
    var greeting = Buffer.alloc(2 + methods.length);
    greeting[0] = VER;
    greeting[1] = methods.length;
    for (var j = 0; j < methods.length; j++) {
      greeting[2 + j] = methods[j];
    }
    socket.write(greeting);
  });
  socket.on('readable', onReadable);
  socket.connect({ host: proxyHost, port: proxyPort });

  return emitter;
}

function SocksHttpAgent(options) {
  if (!(this instanceof SocksHttpAgent)) {
    return new SocksHttpAgent(options);
  }
  http.Agent.call(this, options);
  this._proxyHost = options && options.proxyHost;
  this._proxyPort = options && options.proxyPort;
  this._auths = options && options.auths;
}
util.inherits(SocksHttpAgent, http.Agent);

function SocksHttpsAgent(options) {
  if (!(this instanceof SocksHttpsAgent)) {
    return new SocksHttpsAgent(options);
  }
  https.Agent.call(this, options);
  this._proxyHost = options && options.proxyHost;
  this._proxyPort = options && options.proxyPort;
  this._auths = options && options.auths;
}
util.inherits(SocksHttpsAgent, https.Agent);

function dequeue(agent, name, req) {
  var queue = agent.requests[name];
  var index = queue ? queue.indexOf(req) : -1;
  if (index === -1) {
    return false;
  }
  queue.splice(index, 1);
  if (!queue.length) {
    delete agent.requests[name];
  }
  return true;
}

function addAgentRequest(req) {
  if (req.destroyed) {
    return req.onSocket(null);
  }
  // Node strips the signal before addRequest and defers 'close' until
  // onSocket. Forward destroy() only while waiting for a usable socket.
  var agent = this;
  var destroy = req.destroy;
  var pending = req[kHandshake] = { req: req };
  function cancel(err) {
    var result = destroy.call(this, err);
    if (pending.client) {
      pending.client.destroy();
    } else if (Object.keys(agent.requests).some(function (name) {
      return dequeue(agent, name, req);
    })) {
      req.onSocket(null);
    }
    return result;
  }
  function restore() {
    if (req.destroy === cancel) {
      req.destroy = destroy;
    }
    delete req[kHandshake];
    req.removeListener('socket', restore);
    req.removeListener('close', restore);
  }
  req.destroy = cancel;
  req.once('socket', restore);
  req.once('close', restore);
  http.Agent.prototype.addRequest.apply(this, arguments);
}

function createAgentSocket(req, options, callback) {
  if (dequeue(this, this.getName(options), req)) {
    // Node normally dequeues a replacement on 'free'. Claim it now so
    // simultaneous closes cannot start multiple handshakes for one request.
    return http.Agent.prototype.addRequest.call(this, req, options);
  }
  options = Object.assign({}, options, { [kHandshake]: req[kHandshake] });
  http.Agent.prototype.createSocket.call(this, req, options, callback);
}

function createAgentConnection(options, callback) {
  var agent = this;
  var name = options._agentKey;
  var pending = options[kHandshake];
  delete options[kHandshake];
  var finish = function (err, socket) {
    client.removeListener('error', finish);
    if (pending) {
      pending.client = null;
    }
    if (name) {
      --agent.totalSocketCount;
      if (err) {
        if (pending && pending.req.destroyed) {
          // Let ClientRequest report its original abort reason.
          pending.req.onSocket(null);
        } else {
          callback(err);
        }
        return agent.removeSocket(client._sock, options);
      }
      // Node adds the established socket synchronously in the callback.
      var sockets = agent.sockets[name];
      sockets.splice(sockets.indexOf(client._sock), 1);
    }
    callback(err, socket);
  };
  var targetHost = options.host || options.hostname;
  var client = connect({
    proxyHost: agent._proxyHost,
    proxyPort: agent._proxyPort,
    auths: agent._auths,
    host: targetHost,
    port: options.port || agent.defaultPort
  }, function (socket) {
    if (!(agent instanceof SocksHttpsAgent)) {
      return finish(null, socket);
    }
    var servername = options.servername;
    if (servername === undefined && targetHost && !net.isIP(targetHost)) {
      servername = targetHost;
    }
    if (servername && net.isIP(servername)) {
      servername = undefined;
    }
    var tlsOpts = Object.assign({}, options, {
      socket: socket,
      // TLS still needs the destination for certificate checks without SNI.
      host: targetHost,
      servername: servername,
      rejectUnauthorized: options.rejectUnauthorized !== undefined
        ? options.rejectUnauthorized
        : agent.options.rejectUnauthorized
    });
    delete tlsOpts.hostname;
    delete tlsOpts.port;
    delete tlsOpts.path;
    var tlsSocket;
    try {
      tlsSocket = tls.connect(tlsOpts);
    } catch (err) {
      socket.destroy();
      return finish(err);
    }
    finish(null, tlsSocket);
  });
  // Agent.createSocket only counts sockets after createConnection completes.
  // Reserve the real TCP socket during negotiation so limits and destroy() apply.
  if (name) {
    agent.sockets[name] = agent.sockets[name] || [];
    agent.sockets[name].push(client._sock);
    ++agent.totalSocketCount;
  }
  client.on('error', finish);
  if (pending) {
    pending.client = client;
  }
}

SocksHttpAgent.prototype.addRequest = addAgentRequest;
SocksHttpsAgent.prototype.addRequest = addAgentRequest;
SocksHttpAgent.prototype.createSocket = createAgentSocket;
SocksHttpsAgent.prototype.createSocket = createAgentSocket;
SocksHttpAgent.prototype.createConnection = createAgentConnection;
SocksHttpsAgent.prototype.createConnection = createAgentConnection;

exports.createServer = createServer;
exports.connect = connect;
exports.HttpAgent = SocksHttpAgent;
exports.HttpsAgent = SocksHttpsAgent;
exports.auth = {
  None: authNone,
  UserPassword: authUserPassword
};
