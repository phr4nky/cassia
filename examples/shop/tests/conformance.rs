//! The whole conformance test of the shop.

use cassia_test::Cassia;

#[tokio::test(flavor = "multi_thread")]
async fn conforms() {
    let test = Cassia::new("openapi.yaml").allow_writes();
    test.axum(shop::app()).run().await.assert_clean();
}
