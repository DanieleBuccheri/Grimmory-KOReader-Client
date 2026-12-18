local spec_helper = require("spec_helper")

describe("sync wire transport", function()
    local Wire
    local fixture

    before_each(function()
        spec_helper.setup()
        Wire = require("wire")
    end)

    after_each(function()
        if fixture then
            fixture.stop()
            fixture = nil
        end
        spec_helper.teardown()
    end)

    it("requests over TLS through LuaSec for an https server URL", function()
        fixture = spec_helper.start_http_fixture({
            {
                method = "GET",
                path = "/api/v1/annotations/book/7",
                status = 200,
                headers = { ["Content-Type"] = "application/json" },
                body = "[]",
                expect_headers = { ["Authorization"] = "Bearer live-token" },
                repeat_ = 1,
            },
        })
        local luasec = spec_helper.install_fake_luasec()
        local https_url = fixture.base_url():gsub("^http://", "https://")
        local credentials = { token = "live-token", token_time = os.time() }
        local response = Wire.getAnnotations(https_url, 7, credentials)
        assert.is_nil(response.transport_error, tostring(response.transport_error))
        assert.equals(200, response.code)
        assert.equals("[]", response.body)
        assert.same({ 3 }, luasec.timeouts_seen)
        assert.equals(60, luasec.TIMEOUT,
            "the sync timeout must not leak into other LuaSec users")
    end)
end)
