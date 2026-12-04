/* Сдерживающий слой витрины Omnicard AI.
   Точечное сдерживание: текст в контентных блоках нельзя выделить и перетащить,
   а ссылки, кнопки, поля ввода и контекстные меню работают как обычно.
   Слой влияет только на поведение страницы в браузере.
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

  // Галерея: нет файла — нет блока. Пока скриншоты не залиты, битые кадры
  // не показываются, а опустевшая секция целиком убирается с экрана.
  var GALLERY = 'ul[data-gallery]';
  var GALLERY_ITEM = 'li.gallery-item';
  var SHOT = 'img.shot-img';

  function hideSectionIfEmpty(gallery) {
    var items = gallery.querySelectorAll(GALLERY_ITEM);
    for (var index = 0; index < items.length; index += 1) {
      if (!items[index].hasAttribute('hidden')) {
        return;
      }
    }
    var section = gallery.closest ? gallery.closest('section') : null;
    if (section) {
      section.setAttribute('hidden', '');
    }
  }

  function hideGalleryItem(image) {
    var item = image.closest ? image.closest(GALLERY_ITEM) : null;
    if (!item) {
      return;
    }
    item.setAttribute('hidden', '');
    var gallery = item.closest ? item.closest(GALLERY) : null;
    if (gallery) {
      hideSectionIfEmpty(gallery);
    }
  }

  function onGalleryError(event) {
    var target = event.target;
    if (target && target.tagName === 'IMG' && matches(target, SHOT)) {
      hideGalleryItem(target);
    }
  }

  function setupGallery() {
    var galleries = document.querySelectorAll(GALLERY);
    for (var g = 0; g < galleries.length; g += 1) {
      var gallery = galleries[g];
      var images = gallery.querySelectorAll(SHOT);
      // Картинка, сломавшаяся до выполнения скрипта, уже не пришлёт error.
      for (var index = 0; index < images.length; index += 1) {
        if (images[index].complete && images[index].naturalWidth === 0) {
          hideGalleryItem(images[index]);
        }
      }
      hideSectionIfEmpty(gallery);
      gallery.addEventListener('error', onGalleryError, true);
    }
  }

  function init() {
    disableDecorativeDrag();
    setupGallery();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
