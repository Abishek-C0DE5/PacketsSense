/* PacketSense IDPS — Authenticated Socket.IO Client (Zero Duplicate Bindings) */

(function (global) {
  'use strict';

  const listeners = new Map();
  let socket = null;

  function emitLocal(eventName, payload) {
    const fns = listeners.get(eventName);
    if (!fns) return;
    for (const fn of fns) {
      try {
        fn(payload);
      } catch (err) {
        console.error(`[SocketManager] handler for ${eventName} failed:`, err);
      }
    }
  }

  function bindEventOnSocket(eventName) {
    if (!socket) return;
    socket.off(eventName);
    socket.on(eventName, (payload) => emitLocal(eventName, payload));
  }

  function connect() {
    if (socket) return socket;
    if (typeof global.io !== 'function') {
      console.warn('[SocketManager] socket.io client unavailable.');
      return null;
    }

    const token = global.api ? global.api.getToken() : '';
    socket = global.io({
      auth: { token },
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionAttempts: Infinity,
      reconnectionDelay: 1500,
    });

    socket.on('connect', () => {
      emitLocal('_connected', true);
    });

    socket.on('disconnect', () => {
      emitLocal('_disconnected', true);
    });

    socket.on('connect_error', (err) => {
      emitLocal('_error', err);
    });

    // Attach every registered application event exactly once on the socket instance
    for (const eventName of listeners.keys()) {
      if (!eventName.startsWith('_')) {
        bindEventOnSocket(eventName);
      }
    }

    return socket;
  }

  function on(eventName, handler) {
    if (!listeners.has(eventName)) {
      listeners.set(eventName, new Set());
      if (socket && !eventName.startsWith('_')) {
        bindEventOnSocket(eventName);
      }
    }
    listeners.get(eventName).add(handler);
  }

  function off(eventName, handler) {
    const set = listeners.get(eventName);
    if (!set) return;
    set.delete(handler);
  }

  function emit(eventName, data) {
    if (socket && socket.connected) {
      socket.emit(eventName, data);
    }
  }

  global.SocketManager = {
    connect,
    on,
    off,
    emit,
  };
})(window);
