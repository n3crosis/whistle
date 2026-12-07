var net = require('net');
var tls = require('tls');
var util = require('../util.test');
var config = require('../config.test');

var SOCKS_PORT = config.socksServerPort;
var GREETING = Buffer.from([0x05, 0x01, 0x00]);
var BULK_CHUNK = Buffer.alloc(256 * 1024, 0x41);

function buildSocksReq(host, port) {
  var hostBuf = Buffer.from(host);
  var req = Buffer.alloc(7 + hostBuf.length);
  req[0] = 0x05;
  req[1] = 0x01;
  req[2] = 0x00;
  req[3] = 0x03;
  req[4] = hostBuf.length;
  hostBuf.copy(req, 5);
  req.writeUInt16BE(port, 5 + hostBuf.length);
  return req;
}

function socksConnect(host, port, opts, cb) {
  if (typeof opts === 'function') {
    cb = opts;
    opts = {};
  }
  var connOpts = {
    port: SOCKS_PORT,
    host: '127.0.0.1',
    allowHalfOpen: !!(opts && opts.allowHalfOpen)
  };
  var client = net.connect(connOpts, function() {
    client.write(GREETING);
  });
  var stage = 0;
  client.on('error', util.noop);
  client.on('data', function(chunk) {
    if (stage === 0) {
      stage = 1;
      client.write(buildSocksReq(host, port));
    } else if (stage === 1) {
      stage = 2;
      client.removeAllListeners('data');
      cb(client, chunk);
    }
  });
}

function waitForZero(getCount, cb) {
  var deadline = Date.now() + 2000;
  (function check() {
    getCount(function(count) {
      if (count === 0 || Date.now() >= deadline) {
        count.should.be.equal(0);
        cb();
        return;
      }
      setTimeout(check, 50);
    });
  })();
}

function getSocksConns(cb) {
  util.whistleProxy.socksServer.getConnections(function(err, count) {
    if (err) {
      throw err;
    }
    cb(count);
  });
}

function runAbortLeakTest(next) {
  var total = 3;
  var closed = 0;
  var doneOne = function() {
    if (++closed === total) {
      waitForZero(getSocksConns, next);
    }
  };
  for (var i = 0; i < total; i++) {
    socksConnect('socks-abort.test.w2.org', 443, function(sock) {
      var tlsSock = tls.connect({
        socket: sock,
        servername: 'socks-abort.test.w2.org',
        rejectUnauthorized: false
      }, function() {
        tlsSock.write(
          'POST / HTTP/1.1\r\nHost: socks-abort.test.w2.org\r\n'
          + 'Content-Length: ' + BULK_CHUNK.length + '\r\n\r\n'
        );
        tlsSock.write(BULK_CHUNK);
      });
      tlsSock.on('error', util.noop);
      tlsSock.once('close', doneOne);
    });
  }
}

function runDenyLeakTest(next) {
  socksConnect('socks-deny.test.w2.org', 443, function(sock, reply) {
    reply[0].should.be.equal(0x05);
    reply[1].should.be.equal(0x02);
    sock.once('close', function() {
      var total = 3;
      var closed = 0;
      var doneOne = function() {
        if (++closed === total) {
          waitForZero(getSocksConns, next);
        }
      };
      for (var i = 0; i < total; i++) {
        (function() {
          var c = net.connect(SOCKS_PORT, '127.0.0.1', function() {
            c.write(GREETING);
          });
          c.on('error', util.noop);
          c.once('data', function() {
            c.write(Buffer.concat([buildSocksReq('socks-deny.test.w2.org', 443), BULK_CHUNK]));
            setTimeout(function() {
              c.end();
              setTimeout(function() {
                c.destroy();
              }, 30);
            }, 60);
          });
          c.once('close', doneOne);
        })();
      }
    });
  });
}

function runClientRstLeakTest(next) {
  var active = 0;
  var upstream = net.createServer(function(sock) {
    ++active;
    sock.resume();
    sock.on('error', util.noop);
    sock.once('close', function() {
      --active;
    });
  });
  upstream.listen(0, '127.0.0.1', function() {
    var port = upstream.address().port;
    var total = 3;
    var closed = 0;
    var doneOne = function() {
      if (++closed === total) {
        waitForZero(function(cb) {
          getSocksConns(function(socksCount) {
            cb(socksCount + active);
          });
        }, function() {
          upstream.close(next);
        });
      }
    };
    for (var i = 0; i < total; i++) {
      socksConnect('socks-direct.test.w2.org', port, function(c) {
        c.write('HELLO');
        setTimeout(function() {
          if (c.resetAndDestroy) {
            c.resetAndDestroy();
          } else {
            c.destroy();
          }
        }, 30);
        c.once('close', doneOne);
      });
    }
  });
}

function runCleanFinInFlightLeakTest(next) {
  var upstream = net.createServer(function(sock) {
    sock.on('error', util.noop);
    sock.once('data', function() {
      sock.end();
    });
  });
  upstream.listen(0, '127.0.0.1', function() {
    var port = upstream.address().port;
    var total = 3;
    var closed = 0;
    var doneOne = function() {
      if (++closed === total) {
        waitForZero(getSocksConns, function() {
          upstream.close(next);
        });
      }
    };
    for (var i = 0; i < total; i++) {
      socksConnect('socks-direct.test.w2.org', port, { allowHalfOpen: true }, function(c) {
        c.write('HELLO');
        setTimeout(function() {
          c.write(BULK_CHUNK);
          setTimeout(function() {
            c.end();
            setTimeout(function() {
              c.destroy();
            }, 30);
          }, 30);
        }, 30);
        c.once('close', doneOne);
      });
    }
  });
}

function runSlowDownloadNoTruncationTest(next) {
  var payload = Buffer.alloc(3 * 1024 * 1024, 0x5a);
  var upstream = net.createServer(function(sock) {
    sock.on('error', util.noop);
    sock.once('data', function() {
      sock.end(payload);
    });
  });
  upstream.listen(0, '127.0.0.1', function() {
    var port = upstream.address().port;
    socksConnect('socks-direct.test.w2.org', port, function(c) {
      c.pause();
      c.write('GO');
      setTimeout(function() {
        var received = 0;
        c.on('data', function(chunk) {
          received += chunk.length;
          c.pause();
          setTimeout(function() {
            c.resume();
          }, 1);
        });
        c.once('end', function() {
          received.should.be.equal(payload.length);
          waitForZero(getSocksConns, function() {
            upstream.close(next);
          });
        });
        c.resume();
      }, 200);
    });
  });
}

function runMalformedCmdLeakTest(next) {
  var total = 3;
  var closed = 0;
  var doneOne = function() {
    if (++closed === total) {
      waitForZero(getSocksConns, next);
    }
  };
  for (var i = 0; i < total; i++) {
    (function() {
      var c = net.connect(SOCKS_PORT, '127.0.0.1', function() {
        c.write(GREETING);
      });
      c.on('error', util.noop);
      c.once('data', function() {
        c.write(Buffer.concat([Buffer.from([0x05, 0x99, 0x00, 0x01]), BULK_CHUNK]));
        setTimeout(function() {
          c.end();
          setTimeout(function() {
            c.destroy();
          }, 30);
        }, 60);
      });
      c.once('close', doneOne);
    })();
  }
}

module.exports = function() {
  util.async(function(done) {
    runAbortLeakTest(function() {
      runDenyLeakTest(function() {
        runClientRstLeakTest(function() {
          runCleanFinInFlightLeakTest(function() {
            runSlowDownloadNoTruncationTest(function() {
              runMalformedCmdLeakTest(done);
            });
          });
        });
      });
    });
  });
};
