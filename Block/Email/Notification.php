<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Block\Email;

use MageLion\AiSentinel\Model\Analysis\AlertPresenter;
use Magento\Framework\DataObject;
use Magento\Framework\View\Element\Template;
use Magento\Framework\View\Element\Template\Context;

/**
 * Body of the alert and digest emails. Rendered by the email template's {{block}} directive with
 * the "notification" object prepared by the Mailer.
 */
class Notification extends Template
{
    /**
     * @param Context $context
     * @param AlertPresenter $presenter
     * @param array $data
     */
    public function __construct(
        Context $context,
        private readonly AlertPresenter $presenter,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    /**
     * Returns the notification data prepared by the Mailer.
     *
     * @return DataObject
     */
    public function getNotification(): DataObject
    {
        $notification = $this->getData('notification');
        return new DataObject(is_array($notification) ? $notification : []);
    }

    /**
     * Returns the presenter used to format alert values.
     *
     * @return AlertPresenter
     */
    public function getPresenter(): AlertPresenter
    {
        return $this->presenter;
    }

    /**
     * Returns the colour used to highlight a severity.
     *
     * @param string $code Severity code ("critical"...).
     * @return string Inline CSS colour: email clients ignore stylesheets.
     */
    public function getSeverityColor(string $code): string
    {
        return match ($code) {
            'critical' => '#b30000',
            'high' => '#d9480f',
            'medium' => '#b7791f',
            'low' => '#2b6cb0',
            default => '#666666',
        };
    }
}
