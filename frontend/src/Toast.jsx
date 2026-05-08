import React, { useState, useEffect, useCallback, useRef } from 'react';

const Toast = ({ message, type, onClose }) => {
  const [exiting, setExiting] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => {
      setExiting(true);
      setTimeout(onClose, 300);
    }, 10000);
    return () => clearTimeout(timer);
  }, [onClose]);

  const bgColor = type === 'error'
    ? 'bg-red-900/90 border-red-500'
    : 'bg-green-900/90 border-green-500';
  const textColor = type === 'error' ? 'text-red-200' : 'text-green-200';

  return (
    <div
      className={`flex items-start gap-3 px-4 py-3 rounded-lg border shadow-lg backdrop-blur-sm ${bgColor} ${textColor} transition-all duration-300 ${
        exiting ? 'opacity-0 translate-x-4' : 'opacity-100 translate-x-0'
      }`}
      style={{ minWidth: '300px', maxWidth: '450px' }}
    >
      <span className="text-lg mt-0.5">{type === 'error' ? '⚠' : '✓'}</span>
      <span className="flex-1 text-sm break-words">{message}</span>
      <button
        onClick={() => { setExiting(true); setTimeout(onClose, 300); }}
        className="text-current opacity-60 hover:opacity-100 ml-2 flex-shrink-0"
      >
        ✕
      </button>
    </div>
  );
};

export const useToast = () => {
  const [toasts, setToasts] = useState([]);
  const idRef = useRef(0);

  const addToast = useCallback((message, type = 'success') => {
    const id = ++idRef.current;
    setToasts(prev => [...prev, { id, message, type }]);
  }, []);

  const removeToast = useCallback((id) => {
    setToasts(prev => prev.filter(t => t.id !== id));
  }, []);

  const showError = useCallback((msg) => addToast(msg, 'error'), [addToast]);
  const showSuccess = useCallback((msg) => addToast(msg, 'success'), [addToast]);

  const ToastContainer = () => (
    <div className="fixed top-4 right-4 z-50 flex flex-col gap-2" style={{ pointerEvents: 'none' }}>
      {toasts.map(t => (
        <div key={t.id} style={{ pointerEvents: 'auto' }}>
          <Toast message={t.message} type={t.type} onClose={() => removeToast(t.id)} />
        </div>
      ))}
    </div>
  );

  return { showError, showSuccess, ToastContainer };
};

export default Toast;
