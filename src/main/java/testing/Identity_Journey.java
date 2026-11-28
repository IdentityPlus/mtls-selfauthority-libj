package testing;

import java.math.BigInteger;
import java.nio.file.Path;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.function.Supplier;

import identity.plus.Perimeter;
import identity.plus.Selfauthority;
import identity.plus.selfauthority.util.Filesystem_ID_Wallet;
import identity.plus.selfauthority.util.Filesystem_Service_ID_Wallet;
import identity.plus.selfauthority.util.Mem_Profile_Store;

public class Identity_Journey {   
    public Identity_Journey() {
    }

    public static void main(String[] args) {
        var broker = "mtlsid.org";
        var agent = Selfauthority.provision(
                                new Filesystem_ID_Wallet(Path.of("/media/Work/Testing/selfauthority-libj"), "lib_j agent"),
                                broker,
                                List.of(Path.of("/media/Work/Testing/selfauthority-libj/service-id/identity-plus-root-ca.cer")),
                                () -> {return "RG5IpRh6zRQc35Wcn9Bzkumqt73nBrrA";}
                        );

        var perimeter = new Perimeter(
                            agent, 
                            new Filesystem_Service_ID_Wallet(Path.of("/media/Work/Testing/selfauthority-libj/service-id")),
                            new Mem_Profile_Store(Duration.of(5, ChronoUnit.MINUTES), Duration.of(2, ChronoUnit.HOURS), Duration.of(2, ChronoUnit.DAYS))
                        );
        
        BigInteger target_sn = new BigInteger(System.getProperty("target_sn").replace(":", ""), 16);
        String target_service = System.getProperty("target_srv");
        
        run_test("Getting agents:", () -> agent.agents());
        run_test("Getting trust chain:", () -> perimeter.get_trust_chain());
        run_test("Updating service id:", () -> perimeter.update_service_identity() + "");
        run_test("Renewing service id:", () -> perimeter.renew_service_identity() + "");
        run_test("Updating agent id:", () -> agent.update() + "");
        run_test("Renewing agent id:", () -> agent.renew() + "");
        run_test("Assisting a service enrollment:", () -> agent.assist_enroll(target_service));
        run_test("Checking connection type:", () -> agent.mtls_http_call("GET", "https://selfauthority." + broker + "/api/rest/v2/session/connection-type", "").body());
        run_test("Validating a person's certificate:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Validating an invalid certificate:", () -> perimeter.identity_profile(new BigInteger("129411812341234123412341234123412341234")) + "");
        run_test("Testing caching by validating the same cert again:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Binding a fake local account to person:", () -> perimeter.bind("xyz-fake-self-account-for-testing", target_sn) + "");
        run_test("Pulling profile again to test cache invalidation:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Re-testing caching by validating the same cert again:", () -> perimeter.identity_profile(target_sn) + "");
        run_test("Unbinding the fake local account to person:", () -> perimeter.unbind("xyz-fake-self-account-for-testing") + "");
        run_test("Pulling profile again to test cache invalidation:", () -> perimeter.identity_profile(target_sn) + "");
    }
    
    private static int iterator = 0;
    private static final void run_test(String subject, Supplier<String> sup){
        long tzero = System.currentTimeMillis();
        System.out.println("\n" + ((iterator < 10) ? "0" : "") + (iterator++) + ". " + subject);
        try{
            System.out.println(sup.get());
        }
        catch(Exception e) {
            System.err.println("failed: " + e);
        }
        
        System.out.println("----------------\ndt = " + (System.currentTimeMillis() - tzero) + "ms");
    }
}