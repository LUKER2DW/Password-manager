// Minimal IndexedDB for extension tests. A transaction's callbacks may queue more requests
// before it completes, and another transaction on this store waits until it finishes.

export function keyDatabase(values = new Map()) {
  const transactions = [];
  return {
    open() {
      const opening = {};
      queueMicrotask(() => {
        opening.result = {
          transaction() {
            let started = false;
            const requests = [];
            const step = () => {
              const next = requests.shift();
              if (next) {
                next();
                queueMicrotask(step);
              } else {
                transactions.shift();
                tx.oncomplete?.();
                if (transactions.length) queueMicrotask(transactions[0]);
              }
            };
            const run = () => {
              if (started) return;
              started = true;
              step();
            };
            const request = (operation) => {
              const result = {};
              requests.push(() => {
                result.result = operation();
                result.onsuccess?.();
              });
              return result;
            };
            const tx = { objectStore: () => ({
              get: (name) => request(() => structuredClone(values.get(name))),
              put: (value, name) => request(() => { values.set(name, structuredClone(value)); }),
              delete: (name) => request(() => { values.delete(name); }),
            }) };
            transactions.push(run);
            if (transactions.length === 1) queueMicrotask(run);
            return tx;
          },
          close() {},
        };
        opening.onsuccess();
      });
      return opening;
    },
  };
}
