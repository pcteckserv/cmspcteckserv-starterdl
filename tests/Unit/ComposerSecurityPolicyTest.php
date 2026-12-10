<?php

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;

class ComposerSecurityPolicyTest extends TestCase
{
    public function test_laravel_requirement_preserves_the_reviewed_security_floor(): void
    {
        $manifest = $this->manifest();

        $this->assertSame('^13.46', $manifest['require']['laravel/framework']);
    }

    public function test_only_reviewed_advisories_can_bypass_blocking_and_remain_visible_in_audits(): void
    {
        $audit = $this->manifest()['config']['audit'];

        $this->assertTrue($audit['block-insecure']);
        $this->assertEqualsCanonicalizing([
            'PKSA-4hy6-m98j-dz9f',
            'PKSA-8qx3-n5y5-vvnd',
        ], array_keys($audit['ignore']));
        $this->assertArrayNotHasKey('ignore-severity', $audit);

        foreach ($audit['ignore'] as $exception) {
            $this->assertSame('block', $exception['apply']);
            $this->assertStringContainsString('https://github.com/', $exception['reason']);
        }
    }

    public function test_locked_laravel_satisfies_the_reviewed_security_floor(): void
    {
        $lock = json_decode(file_get_contents(dirname(__DIR__, 2).'/composer.lock'), true, flags: JSON_THROW_ON_ERROR);
        $packages = array_column($lock['packages'], null, 'name');

        $version = ltrim($packages['laravel/framework']['version'], 'v');
        $this->assertTrue(version_compare($version, '13.46.0', '>='));
        $this->assertTrue(version_compare($version, '14.0.0', '<'));
    }

    private function manifest(): array
    {
        return json_decode(file_get_contents(dirname(__DIR__, 2).'/composer.json'), true, flags: JSON_THROW_ON_ERROR);
    }
}
