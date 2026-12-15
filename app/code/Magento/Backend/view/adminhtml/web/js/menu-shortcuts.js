/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
define(['mage/translate'], function ($t) {
    'use strict';

    /** Match localized menu labels without requiring accents or exact casing. */
    function normalize(text) {
        return text.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    }

    /** Read only navigable links in the current user's rendered menu. */
    function getPages(menu) {
        var pages = [];

        menu.querySelectorAll('li[data-ui-id] > a[href]').forEach(function (link) {
            var item = link.parentElement,
                path = [],
                title = link.textContent.trim(),
                parent = item.parentElement.closest('li[data-ui-id]'),
                label;

            if (!title || !/^https?:$/.test(link.protocol) || !link.getAttribute('href') ||
                link.getAttribute('href').startsWith('#') || link.hasAttribute('onclick')) {
                return;
            }

            while (parent) {
                label = parent.querySelector(':scope > a, :scope > .submenu-group-title');

                if (label && label.textContent.trim() !== path[0]) {
                    path.unshift(label.textContent.trim());
                }
                parent = parent.parentElement.closest('li[data-ui-id]');
            }
            pages.push({
                id: item.dataset.uiId,
                link: link,
                title: title,
                path: path.join(' › '),
                name: normalize(title),
                keywords: normalize(path.concat(title).join(' '))
            });
        });

        return pages;
    }

    /** Never persist menu labels, URLs or session keys. */
    function readFavorites(key) {
        var ids;

        try {
            ids = JSON.parse(localStorage.getItem(key));
        } catch (error) {
            return new Set();
        }

        return new Set(Array.isArray(ids) ? ids : []);
    }

    return function (config, element) {
        var menu = document.querySelector('#nav'),
            trigger = element.querySelector('.menu-shortcuts-trigger'),
            dialog = element.querySelector('dialog'),
            input = dialog.querySelector('input'),
            list = dialog.querySelector('ul'),
            status = dialog.querySelector('[role="status"]'),
            template = dialog.querySelector('template'),
            storageKey = 'admin.menu.favorites.' + element.dataset.userId,
            favorites = readFavorites(storageKey),
            pages;

        if (!menu || !dialog.showModal) {
            return;
        }

        /** Keep the button in place until the next search so focus doesn't jump. */
        function toggleFavorite(page) {
            if (favorites.has(page.id)) {
                favorites.delete(page.id);
            } else {
                favorites.add(page.id);
            }
            page.star.setAttribute('aria-pressed', favorites.has(page.id));

            try {
                localStorage.setItem(storageKey, JSON.stringify(Array.from(favorites)));
            } catch (error) {
                status.textContent = $t('Browser storage is unavailable. Favorites will reset on reload.');
            }
        }

        /** Build once on first use, retaining the original destination and target. */
        function createRow(page) {
            var row = template.content.firstElementChild.cloneNode(true),
                link = row.querySelector('a'),
                star = row.querySelector('button');

            link.href = page.link.href;
            link.target = page.link.target;
            link.querySelector('strong').textContent = page.title;
            link.querySelector('small').textContent = page.path;
            star.setAttribute('aria-label', $t('Favorite %1').replace('%1', page.title));
            star.setAttribute('aria-pressed', favorites.has(page.id));
            star.addEventListener('click', toggleFavorite.bind(null, page));
            page.row = row;
            page.star = star;
        }

        /** Prefer page names over section matches, preserving menu order for ties. */
        function render() {
            var query = normalize(input.value.trim()),
                terms = query.split(/\s+/),
                matches = pages.filter(function (page) {
                    return terms.every(function (term) {
                        return page.keywords.includes(term);
                    });
                });

            function rank(page) {
                if (!query) {
                    return favorites.has(page.id) ? 0 : 1;
                }

                if (page.name === query) {
                    return 0;
                }

                return page.name.startsWith(query) ? 1 : page.name.includes(query) ? 2 : 3;
            }

            matches.sort(function (a, b) {
                return rank(a) - rank(b);
            });
            list.replaceChildren(...matches.map(function (page) {
                return page.row;
            }));
            list.scrollTop = 0;
            status.textContent = matches.length ? $t('Pages: %1').replace('%1', matches.length) :
                $t('No matching pages. Try a different page or menu name.');
        }

        /** Open from the header or keyboard, leaving record search independent. */
        function open() {
            if (!pages) {
                pages = getPages(menu);
                pages.forEach(createRow);
            }
            input.value = '';
            render();
            dialog.showModal();
            input.focus();
        }

        if (/Mac|iPhone|iPad/.test(navigator.platform)) {
            trigger.querySelector('kbd').textContent = '⌘ K';
        }
        trigger.hidden = false;
        trigger.addEventListener('click', open);
        dialog.querySelector('.menu-shortcuts-close').addEventListener('click', function () {
            dialog.close();
        });
        input.addEventListener('input', render);
        dialog.addEventListener('keydown', function (event) {
            var row = event.target.closest('li'),
                next;

            if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) {
                return;
            }

            if (event.key === 'Escape') {
                event.preventDefault();
                dialog.close();
            } else if (event.key === 'Enter' && event.target === input && list.firstElementChild) {
                event.preventDefault();
                list.querySelector('a').click();
            } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                event.preventDefault();

                if (event.key === 'ArrowDown') {
                    next = row ? row.nextElementSibling : list.firstElementChild;
                } else {
                    next = row ? row.previousElementSibling : list.lastElementChild;
                }
                (next ? next.querySelector('a') : input).focus();
            }
        });
        document.addEventListener('keydown', function (event) {
            if (event.defaultPrevented || event.isComposing || event.altKey || event.shiftKey ||
                !(event.ctrlKey || event.metaKey) || (event.key !== 'k' && event.key !== 'K') ||
                event.target.isContentEditable ||
                event.target.closest('input, textarea, select, [role="textbox"]') ||
                document.querySelector('dialog[open], ._has-modal') || !trigger.getClientRects().length) {
                return;
            }
            event.preventDefault();
            open();
        });
    };
});
