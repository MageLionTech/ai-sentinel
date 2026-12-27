<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use Magento\Ui\Component\Listing\Columns\Column;

/**
 * "View" link to the alert detail page, for any grid whose rows carry an alert_id (alerts, events).
 */
class AlertLinkActions extends Column
{
    private const VIEW_PATH = 'magelion_aisentinel/alert/view';

    /**
     * @param ContextInterface $context
     * @param UiComponentFactory $uiComponentFactory
     * @param UrlInterface $urlBuilder
     * @param array $components
     * @param array $data
     */
    public function __construct(
        ContextInterface $context,
        UiComponentFactory $uiComponentFactory,
        private readonly UrlInterface $urlBuilder,
        array $components = [],
        array $data = []
    ) {
        parent::__construct($context, $uiComponentFactory, $components, $data);
    }

    /**
     * Adds the link to the alert view to each row.
     *
     * @param array $dataSource
     * @return array
     */
    public function prepareDataSource(array $dataSource)
    {
        if (!isset($dataSource['data']['items'])) {
            return $dataSource;
        }
        // Iterate the array itself (not "?? []"): a reference into a temporary would drop the links.
        foreach ($dataSource['data']['items'] as &$item) {
            if (!empty($item['alert_id'])) {
                $item[$this->getData('name')] = [
                    'view' => [
                        'href' => $this->urlBuilder->getUrl(self::VIEW_PATH, ['id' => $item['alert_id']]),
                        'label' => __('View alert'),
                    ],
                ];
            }
        }
        unset($item);
        return $dataSource;
    }
}
