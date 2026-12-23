var util = require('../util.test');
var config = require('../config.test');
var socks = require('../../lib/socks');

module.exports = function() {
  // Exercise Whistle's own SOCKS listener and its HTTP CONNECT bridge.
  util.request({
    url: 'http://127.0.0.1:' + config.serverPort + '/socks-port',
    proxy: null,
    agent: new socks.HttpAgent({ proxyPort: config.whistleSocksPort })
  }, function(res, data) {
    data.url.should.be.equal('/socks-port');
  });

  util.request('http://socks1.w2.org/index.html', function(res, data) {
    data.port.should.be.equal(1080);
  });
  util.request('https://socks1.w2.org/index.html', function(res, data) {
    data.body.should.be.equal('test');
  });

  util.request('http://socks2.w2.org/index.html', function(res, data) {
    data.port.should.be.equal(1118);
  });
  util.request('https://socks2.w2.org/index.html', function(res, data) {
    data.body.should.be.equal('test');
  });

  util.request('http://socks3.w2.org/index.html', function(res, data) {
    data.port.should.be.equal(1080);
  });
  util.request('https://socks3.w2.org/index.html', function(res, data) {
    data.body.should.be.equal('test');
  });

  util.request('http://socks4.w2.org/index.html', function(res, data) {
    data.port.should.be.equal(1118);
  });
  util.request('https://socks4.w2.org/index.html', function(res, data) {
    data.body.should.be.equal('test');
  });

  util.request('http://socks5.w2.org/index.html', function(res, data) {
    data.port.should.be.equal(1080);
  });
  util.request('https://socks5.w2.org/index.html', function(res, data) {
    data.body.should.be.equal('test');
  });

  util.request('http://socks6.w2.org/index.html', function(res, data) {
    data.port.should.be.equal(1118);
  });
  util.request('https://socks6.w2.org/index.html', function(res, data) {
    data.body.should.be.equal('test');
  });

  util.request('http://socks7.w2.org/index.html', function(res, data) {
    data.port.should.be.equal(1080);
  });
  util.request('https://socks7.w2.org/index.html', function(res, data) {
    data.body.should.be.equal('test');
  });

  util.request('http://socks8.w2.org/index.html', function(res, data) {
    data.port.should.be.equal(1118);
  });
  util.request('https://socks8.w2.org/index.html', function(res, data) {
    data.body.should.be.equal('test');
  });
};
