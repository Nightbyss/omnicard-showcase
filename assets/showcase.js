/* Сдерживающий слой витрины Omnicard AI (план §5.2).
   Точечное сдерживание: текст в контентных блоках нельзя выделить и перетащить,
   а ссылки, кнопки, поля ввода и контекстные меню работают как обычно.
   Слой не защищает от view-source, devtools и скриншотов.
   Без зависимостей, без сети, без аналитики. */

(function () {
  'use strict';

  // Контентная область: только здесь ограничиваем меню и перетаскивание.
  var CONTENT = 'main';
  // Интерактив и поля ввода: не трогаем никогда.
  var INTERACTIVE =
    'a, button, input, textarea, select, [contenteditable="true"], [role="button"]';

  function matches(target, selector) {
    return Boolean(target && typeof target.closest === 'function' && target.closest(selector));
  }

  function isInteractive(target) {
    return matches(target, INTERACTIVE);
  }

  // Контекстное меню, перетаскивание и начало выделения — только в контенте
  // и только вне ссылок, кнопок и полей ввода.
  function blockOnContent(event) {
    if (isInteractive(event.target) || !matches(event.target, CONTENT)) {
      return;
    }
    event.preventDefault();
  }

  ['contextmenu', 'dragstart', 'selectstart'].forEach(function (name) {
    document.addEventListener(name, blockOnContent, { passive: false });
  });

  // Ctrl/Cmd+C, Ctrl/Cmd+A и Ctrl+Insert — по event.code, чтобы работало
  // на любой раскладке. Ctrl+U, Ctrl+S, Ctrl+P и devtools не блокируем.
  var BLOCKED_CODES = ['KeyC', 'KeyA', 'Insert'];

  document.addEventListener('keydown', function (event) {
    if (!event.ctrlKey && !event.metaKey) {
      return;
    }
    // Ctrl+Shift+* и Ctrl+Alt+* — системные и devtools: не трогаем.
    if (event.shiftKey || event.altKey) {
      return;
    }
    if (isInteractive(event.target)) {
      return;
    }
    if (BLOCKED_CODES.indexOf(event.code) === -1) {
      return;
    }
    event.preventDefault();
  });

  // Перетаскивание отключаем только декоративным изображениям.
  function disableDecorativeDrag() {
    var images = document.querySelectorAll('img.decorative');
    for (var index = 0; index < images.length; index += 1) {
      images[index].setAttribute('draggable', 'false');
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', disableDecorativeDrag);
  } else {
    disableDecorativeDrag();
  }
})();
