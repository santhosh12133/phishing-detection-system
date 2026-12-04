import unittest

from text_analysis import analyze_text


class TextAnalysisTests(unittest.TestCase):
    def test_neutral_text_has_low_risk_and_no_findings(self):
        result = analyze_text('The office will be closed on Friday for maintenance.')

        self.assertEqual(result['score'], 0)
        self.assertEqual(result['label'], 'Looks safe')
        self.assertEqual(result['findings'], [])

    def test_phishing_signals_are_reported_and_bounded(self):
        result = analyze_text(
            'Urgent: verify your password immediately or your account will be suspended. '
            'Visit http://bit.ly/secure to update your credit card.'
        )

        self.assertEqual(result['score'], 100)
        self.assertEqual(result['label'], 'Likely phishing')
        self.assertEqual(result['links'], ['http://bit.ly/secure'])
        self.assertEqual(
            {finding['name'] for finding in result['findings']},
            {'credential_request', 'urgency', 'account_threat', 'payment_request', 'suspicious_link'},
        )

    def test_single_strong_signal_is_suspicious(self):
        examples = (
            'Your account is blocked.',
            'Please send us your password.',
            'Visit http://bit.ly/account to continue.',
        )

        for message in examples:
            with self.subTest(message=message):
                result = analyze_text(message)

                self.assertGreater(result['score'], 0)
                self.assertEqual(result['label'], 'Suspicious')
                self.assertEqual(result['level'], 'elevated')

    def test_direct_threat_is_high_risk_while_greeting_stays_low(self):
        threats = (
            'I will kill you for this.',
            "I'm going to hurt you.",
            "I'll attack them.",
            'We are going to beat him up.',
        )
        harmless_or_negated = (
            'hi',
            'The script will kill the process if it hangs.',
            'I will not kill you.',
            "I don't want to hurt you.",
        )

        for message in threats:
            with self.subTest(message=message):
                result = analyze_text(message)
                self.assertEqual(result['label'], 'Threatening message')
                self.assertEqual(result['level'], 'high')
                self.assertIn('threatening_language', {finding['name'] for finding in result['findings']})

        for message in harmless_or_negated:
            with self.subTest(message=message):
                result = analyze_text(message)
                self.assertEqual(result['label'], 'Looks safe')
                self.assertEqual(result['findings'], [])


    def test_ordinary_website_and_email_wording_is_not_flagged(self):
        for message in (
            'Please confirm the meeting time.',
            'Welcome back. Enter your password to sign in. Forgot password?',
            'Sign in | Create account | Help',
            'Your subscription renews on 5 May.',
            'I will hurt your feelings if you skip lunch.',
        ):
            with self.subTest(message=message):
                self.assertEqual(analyze_text(message)['level'], 'low')

    def test_urgency_alone_stays_below_suspicious(self):
        self.assertEqual(analyze_text('Urgent: please review this message.')['level'], 'low')

    def test_indian_kyc_and_delivery_scams(self):
        kyc = analyze_text('Dear Customer, your SBI account will be blocked today. Update your PAN card now: http://bit.ly/sbi-kyc')
        self.assertEqual(kyc['level'], 'high')
        self.assertIn('kyc_lure', {f['name'] for f in kyc['findings']})
        parcel = analyze_text('Your parcel is on hold due to incomplete address. Pay the redelivery fee at www.indiapost-track.top/pay')
        self.assertIn('delivery_lure', {f['name'] for f in parcel['findings']})
        self.assertIn('suspicious_link', {f['name'] for f in parcel['findings']})
        self.assertEqual(parcel['level'], 'elevated')

    def test_links_to_official_sites_are_not_suspicious(self):
        result = analyze_text('Read https://www.paypal.com/help or https://github.com/features')
        self.assertEqual(result['findings'], [])
        self.assertEqual(result['links'], ['https://www.paypal.com/help', 'https://github.com/features'])

    def test_lookalike_and_brand_links_are_suspicious(self):
        for message in ('Sign in at https://paypa1.com/login', 'Visit https://amazon-refund.xyz/claim'):
            with self.subTest(message=message):
                self.assertIn('suspicious_link', {f['name'] for f in analyze_text(message)['findings']})

    def test_combined_phishing_signals_are_high_risk(self):
        result = analyze_text('Your account is blocked. Sign in to restore access.')
        self.assertEqual(result['level'], 'high')

    def test_threats_against_named_people_are_detected(self):
        for message in ('We will hurt your family.', "I'm going to attack your coworker if you report this."):
            with self.subTest(message=message):
                self.assertIn('threatening_language', {f['name'] for f in analyze_text(message)['findings']})

    def test_punycode_link_in_any_label_is_flagged(self):
        result = analyze_text('Log in at http://www.xn--pple-43d.com/login')
        self.assertIn('suspicious_link', {f['name'] for f in result['findings']})


if __name__ == '__main__':
    unittest.main()